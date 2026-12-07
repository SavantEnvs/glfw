// Fuzz GLFW's X11 drag-and-drop receiver: the XdndEnter/XdndPosition/XdndDrop ClientMessage
// handlers in processEvent (src/x11_window.c), the XdndSelection SelectionNotify handler, and
// _glfwParseUriList (src/init.c), which turns the dropped text/uri-list into the paths passed to
// the drop callback. The drag source is another X client, so every message and the dropped data
// are untrusted. Here the source is a second X connection in this process, driven by the input:
// XDND version, inline or XdndTypeList type list, position, drop timestamp, and how it answers
// the SelectionRequest (refuse, or a property of chosen type/format holding the input's bytes).
// Single-threaded: GLFW never blocks in this path, so the harness alternates between the source
// connection and glfwPollEvents. A private Xvfb and one hidden GLFW window are set up once; every
// input starts with a fresh XdndEnter, which resets GLFW's per-drag state.
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#define GLFW_EXPOSE_NATIVE_X11
#include <GLFW/glfw3native.h>
#include <X11/Xatom.h>
#include <stdint.h>
#include <string.h>

#include "xvfb_helper.h"

static GLFWwindow* win;
static Display* gdpy;   // GLFW's connection
static Display* sdpy;   // the drag source's connection
static Window swin, target;
static Atom XdndAware, XdndEnter, XdndPosition, XdndDrop, XdndSelection, XdndTypeList;
static Atom XdndActionCopy, URI_LIST, TEXT_PLAIN, UTF8_STRING, OTHER;
static size_t dropped_bytes;

static const uint8_t* sp;
static size_t sn;
static int next_u8(void) { if (!sn) return 0; sn--; return *sp++; }

static Atom pick_atom(void)
{
    switch (next_u8() % 6)
    {
    case 0: case 1: return URI_LIST;
    case 2: return TEXT_PLAIN;
    case 3: return UTF8_STRING;
    case 4: return OTHER;
    default: return None;
    }
}

// The type of the property the source writes in answer(). Unlike the XdndEnter/XdndTypeList type
// slots, which are just data GLFW reads, this is a protocol atom of XChangeProperty: None there is a
// BadAtom request on the harness's own connection (Xlib's default handler then exit()s), so the
// sixth choice is XA_STRING instead of None.
static Atom pick_prop_type(void)
{
    switch (next_u8() % 6)
    {
    case 0: case 1: return URI_LIST;
    case 2: return TEXT_PLAIN;
    case 3: return UTF8_STRING;
    case 4: return OTHER;
    default: return XA_STRING;
    }
}

static void drop_cb(GLFWwindow* w, int count, const char** paths)
{
    (void) w;
    for (int i = 0; i < count; i++)
        dropped_bytes += strlen(paths[i]);
}

static void send_msg(Atom type, long l1, long l2, long l3, long l4)
{
    XEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.xclient.type = ClientMessage;
    ev.xclient.window = target;
    ev.xclient.message_type = type;
    ev.xclient.format = 32;
    ev.xclient.data.l[0] = (long) swin;
    ev.xclient.data.l[1] = l1;
    ev.xclient.data.l[2] = l2;
    ev.xclient.data.l[3] = l3;
    ev.xclient.data.l[4] = l4;
    XSendEvent(sdpy, target, False, NoEventMask, &ev);
}

static void answer(const XSelectionRequestEvent* req)
{
    XEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.xselection.type = SelectionNotify;
    ev.xselection.requestor = req->requestor;
    ev.xselection.selection = req->selection;
    ev.xselection.target = req->target;
    ev.xselection.time = req->time;
    int kind = next_u8() % 4;
    if (kind == 0)
        ev.xselection.property = None;               // refuse
    else
    {
        Atom prop = req->property != None ? req->property : XdndSelection;
        Atom type = kind == 3 ? pick_prop_type() : req->target;
        int format = (kind == 3 && (next_u8() & 1)) ? 16 : 8;
        size_t len = sn;                             // the rest of the input is the drop data
        if (format == 16)
            len /= 2;
        XChangeProperty(sdpy, req->requestor, prop, type, format, PropModeReplace,
                        sp, (int) len);
        sp += sn; sn = 0;
        ev.xselection.property = prop;
    }
    XSendEvent(sdpy, req->requestor, False, NoEventMask, &ev);
}

static void pump(void)
{
    XSync(sdpy, False);
    XSync(gdpy, False);
    glfwPollEvents();
    while (XPending(sdpy))
    {
        XEvent ev;
        XNextEvent(sdpy, &ev);
        if (ev.type == SelectionRequest)
            answer(&ev.xselectionrequest);
    }
    XSync(sdpy, False);
    XSync(gdpy, False);
    glfwPollEvents();
}

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void) argc; (void) argv;
    start_xvfb();
    glfwSetErrorCallback(on_error);
#ifdef GLFW_PLATFORM
    glfwInitHint(GLFW_PLATFORM, GLFW_PLATFORM_X11);
#endif
    if (!glfwInit())
    {
        fprintf(stderr, "fuzz_x11_drop: glfwInit (X11) failed; is Xvfb installed?\n");
        abort();
    }
    glfwWindowHint(GLFW_CLIENT_API, GLFW_NO_API);
    glfwWindowHint(GLFW_VISIBLE, GLFW_FALSE);
    win = glfwCreateWindow(64, 64, "fuzz", NULL, NULL);
    if (!win)
        abort();
    glfwSetDropCallback(win, drop_cb);
    gdpy = glfwGetX11Display();
    target = glfwGetX11Window(win);

    sdpy = XOpenDisplay(NULL);
    if (!sdpy)
        abort();
    swin = XCreateSimpleWindow(sdpy, DefaultRootWindow(sdpy), 0, 0, 1, 1, 0, 0, 0);
    XdndAware = XInternAtom(sdpy, "XdndAware", False);
    XdndEnter = XInternAtom(sdpy, "XdndEnter", False);
    XdndPosition = XInternAtom(sdpy, "XdndPosition", False);
    XdndDrop = XInternAtom(sdpy, "XdndDrop", False);
    XdndSelection = XInternAtom(sdpy, "XdndSelection", False);
    XdndTypeList = XInternAtom(sdpy, "XdndTypeList", False);
    XdndActionCopy = XInternAtom(sdpy, "XdndActionCopy", False);
    URI_LIST = XInternAtom(sdpy, "text/uri-list", False);
    TEXT_PLAIN = XInternAtom(sdpy, "text/plain", False);
    UTF8_STRING = XInternAtom(sdpy, "UTF8_STRING", False);
    OTHER = XInternAtom(sdpy, "MAYHEM_OTHER_TYPE", False);
    XSync(sdpy, False);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    sp = data;
    sn = size;

    int b0 = next_u8();
    long version = b0 % 7;                 // GLFW speaks XDND 5; 6 must be ignored
    int use_list = (b0 >> 3) & 1;
    long t[3];
    for (int i = 0; i < 3; i++)
        t[i] = (long) pick_atom();
    if (use_list)
    {
        Atom list[8];
        int n = next_u8() % 9;
        for (int i = 0; i < n; i++)
            list[i] = pick_atom();
        XChangeProperty(sdpy, swin, XdndTypeList, XA_ATOM, 32, PropModeReplace,
                        (unsigned char*) list, n);
    }
    XSetSelectionOwner(sdpy, XdndSelection, swin, CurrentTime);
    send_msg(XdndEnter, (version << 24) | use_list, t[0], t[1], t[2]);
    int x = next_u8(), y = next_u8();
    send_msg(XdndPosition, 0, (x << 16) | y, CurrentTime, (long) XdndActionCopy);
    send_msg(XdndDrop, 0, CurrentTime, 0, 0);
    pump();
    if (use_list)
        XDeleteProperty(sdpy, swin, XdndTypeList);
    XSync(sdpy, False);
    return 0;
}
