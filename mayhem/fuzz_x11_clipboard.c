// Fuzz GLFW's X11 clipboard reader, glfwGetClipboardString -> getSelectionString
// (src/x11_window.c): SelectionNotify handling, the INCR incremental-transfer loop, and the
// Latin-1 -> UTF-8 conversion. The clipboard owner is another X client, so everything it sends
// is untrusted. Here that client is a thread in this process with its own X connection that owns
// CLIPBOARD and answers GLFW's SelectionRequests from the fuzz input: refuse, reply directly
// with a chosen property type/format/bytes, or start an INCR transfer and send chunks (each with
// its own type/format/bytes) until a final zero-length chunk, as the INCR protocol requires.
// A private Xvfb is started once per process. Per input the owner re-takes the selection and
// replays only that input's script, so no state carries over between inputs.
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

#include "xvfb_helper.h"

static Display* odpy;          // the hostile owner's connection
static Window owin;
static Atom CLIPBOARD, UTF8_STRING, INCR, TARGETS, OTHER;
static int cmd_pipe[2], ack_pipe[2];

// The current input's script, read only by the owner thread while main waits in GLFW.
static const uint8_t* sp;
static size_t sn;

static int next_u8(void) { if (!sn) return 0; sn--; return *sp++; }
static size_t next_bytes(unsigned char* buf, size_t max)
{
    size_t len = (size_t) next_u8() << 2 | (next_u8() & 3);
    if (len > max) len = max;
    if (len > sn) len = sn;
    memcpy(buf, sp, len);
    sp += len; sn -= len;
    return len;
}

static Atom pick_type(Atom requested)
{
    switch (next_u8() % 6)
    {
    case 0: case 1: return requested;
    case 2: return UTF8_STRING;
    case 3: return XA_STRING;
    case 4: return INCR;
    default: return OTHER;
    }
}

// Writes one property of fuzz-chosen type/format/content; returns the item count written.
// With 'nonempty', at least one item is written: a zero-length chunk ends an INCR transfer.
static int put_prop(Window w, Atom prop, Atom type, int nonempty)
{
    static const int formats[] = { 8, 8, 16, 32 };
    unsigned char raw[1024];
    int format = formats[next_u8() & 3];
    memset(raw, 'A', sizeof(raw));
    size_t len = next_bytes(raw, sizeof(raw) / 2);
    if (nonempty && len < 4)
        len = 4;
    int n;
    if (format == 8)
    {
        n = (int) len;
        XChangeProperty(odpy, w, prop, type, 8, PropModeReplace, raw, n);
    }
    else if (format == 16)
    {
        short v[512];
        n = (int) (len / 2);
        memcpy(v, raw, (size_t) n * 2);
        XChangeProperty(odpy, w, prop, type, 16, PropModeReplace, (unsigned char*) v, n);
    }
    else
    {
        long v[128];
        n = (int) (len / 4);
        for (int i = 0; i < n; i++)
        {
            uint32_t x;
            memcpy(&x, raw + 4 * i, 4);
            v[i] = (long) x;
        }
        XChangeProperty(odpy, w, prop, type, 32, PropModeReplace, (unsigned char*) v, n);
    }
    return n;
}

static void notify(const XSelectionRequestEvent* req, Atom prop)
{
    XEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.xselection.type = SelectionNotify;
    ev.xselection.display = odpy;
    ev.xselection.requestor = req->requestor;
    ev.xselection.selection = req->selection;
    ev.xselection.target = req->target;
    ev.xselection.property = prop;
    ev.xselection.time = req->time;
    XSendEvent(odpy, req->requestor, False, 0, &ev);
    XFlush(odpy);
}

static void wait_property_delete(Window w, Atom prop)
{
    XEvent ev;
    for (;;)
    {
        XWindowEvent(odpy, w, PropertyChangeMask, &ev);
        if (ev.xproperty.atom == prop && ev.xproperty.state == PropertyDelete)
            return;
    }
}

static void answer(const XSelectionRequestEvent* req)
{
    Atom prop = req->property != None ? req->property : req->target;
    int kind = next_u8() % 4;
    if (kind == 0 || !sn)
    {
        notify(req, None);                      // refuse the conversion
        return;
    }
    Atom type = pick_type(req->target);
    if (kind == 1)
    {
        notify(req, prop);                      // claim success but write nothing
        return;
    }
    if (type != INCR)
    {
        put_prop(req->requestor, prop, type, 0);   // direct reply
        notify(req, prop);
        return;
    }
    // INCR transfer: announce, then one chunk per deletion of the property by the requestor,
    // ending with the zero-length chunk the protocol requires (so the requestor never stalls).
    XSelectInput(odpy, req->requestor, PropertyChangeMask);
    long total = (long) next_u8() << 8;
    XChangeProperty(odpy, req->requestor, prop, INCR, 32, PropModeReplace,
                    (unsigned char*) &total, 1);
    notify(req, prop);
    wait_property_delete(req->requestor, prop);
    int chunks = next_u8() % 9;
    for (int i = 0; i < chunks && sn; i++)
    {
        Atom ctype = pick_type(req->target);
        if (ctype == INCR) ctype = OTHER;
        put_prop(req->requestor, prop, ctype, 1);
        XFlush(odpy);
        wait_property_delete(req->requestor, prop);
    }
    XChangeProperty(odpy, req->requestor, prop, req->target, 8, PropModeReplace,
                    (const unsigned char*) "", 0);
    XFlush(odpy);
    wait_property_delete(req->requestor, prop);
    XSelectInput(odpy, req->requestor, NoEventMask);
    XFlush(odpy);
}

static void* owner_main(void* arg)
{
    (void) arg;
    struct pollfd fds[2] = { { cmd_pipe[0], POLLIN, 0 }, { ConnectionNumber(odpy), POLLIN, 0 } };
    for (;;)
    {
        while (XPending(odpy))
        {
            XEvent ev;
            XNextEvent(odpy, &ev);
            if (ev.type == SelectionRequest)
                answer(&ev.xselectionrequest);
        }
        if (poll(fds, 2, -1) < 0)
            continue;
        if (fds[0].revents & POLLIN)
        {
            char c;
            if (read(cmd_pipe[0], &c, 1) != 1)
                abort();
            // New input: take the selection back (GLFW's own glfwSetClipboardString is never
            // called, so the owner is always this client), then let main call into GLFW.
            XSetSelectionOwner(odpy, CLIPBOARD, owin, CurrentTime);
            XSync(odpy, False);
            if (write(ack_pipe[1], "k", 1) != 1)
                abort();
        }
    }
    return NULL;
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void) argc; (void) argv;
    start_xvfb();
    glfwSetErrorCallback(on_error);
#ifdef GLFW_PLATFORM
    glfwInitHint(GLFW_PLATFORM, GLFW_PLATFORM_X11);
#endif
    if (!glfwInit())   // calls XInitThreads, so a second connection on another thread is safe
    {
        fprintf(stderr, "fuzz_x11_clipboard: glfwInit (X11) failed; is Xvfb installed?\n");
        abort();
    }
    odpy = XOpenDisplay(NULL);
    if (!odpy)
        abort();
    owin = XCreateSimpleWindow(odpy, DefaultRootWindow(odpy), 0, 0, 1, 1, 0, 0, 0);
    CLIPBOARD = XInternAtom(odpy, "CLIPBOARD", False);
    UTF8_STRING = XInternAtom(odpy, "UTF8_STRING", False);
    INCR = XInternAtom(odpy, "INCR", False);
    TARGETS = XInternAtom(odpy, "TARGETS", False);
    OTHER = XInternAtom(odpy, "MAYHEM_OTHER_TYPE", False);
    XSync(odpy, False);
    if (pipe(cmd_pipe) || pipe(ack_pipe))
        abort();
    pthread_t t;
    if (pthread_create(&t, NULL, owner_main, NULL))
        abort();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    char c;
    sp = data;
    sn = size;
    if (write(cmd_pipe[1], "n", 1) != 1 || read(ack_pipe[0], &c, 1) != 1)
        abort();
    (void) glfwGetClipboardString(NULL);
    return 0;
}
