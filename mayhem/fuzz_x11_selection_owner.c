// Fuzz GLFW's X11 selection owner: handleSelectionRequest -> writeTargetToProperty
// (src/x11_window.c). When an application calls glfwSetClipboardString (CLIPBOARD) or
// glfwSetX11SelectionString (PRIMARY), GLFW's helper window owns that selection, and every other
// X client may ask it to convert the selection. Each request names the requestor's target
// (TARGETS, MULTIPLE, SAVE_TARGETS, UTF8_STRING, STRING or anything else) and property; for
// MULTIPLE, GLFW reads the requestor's ATOM_PAIR property (any format, any item count) and writes
// one property per pair. All of that is untrusted.
//
// Here the requestor is a second X connection in this process, driven by the input. Per input:
// GLFW is given a fresh selection string from the input (so it re-takes ownership and the
// string depends only on this input), then the requestor sends up to 8 XConvertSelection
// requests, each with a target, a property (or None, the legacy form), and for MULTIPLE an
// ATOM_PAIR property of input-chosen type, format (8/16/32) and item count. Single-threaded:
// GLFW never blocks here, so the harness alternates XSync on both connections with
// glfwPollEvents, which is where GLFW answers. The requestor deletes its properties at the end
// of each input. A private Xvfb is started once per process.
//
// The requestor only sends valid X requests (its own window, interned atoms, formats 8/16/32).
// In the format-32 ATOM_PAIR data, the property half of each pair is always an interned atom:
// GLFW passes it straight to XChangeProperty, and None there is a BadAtom on GLFW's connection,
// which Xlib's default handler turns into exit() on every such input. The target half may be
// None (GLFW only compares it).
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#define GLFW_EXPOSE_NATIVE_X11
#include <GLFW/glfw3native.h>
#include <X11/Xatom.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "xvfb_helper.h"

static Display* gdpy;   // GLFW's connection
static Display* rdpy;   // the requestor's connection
static Window rwin;
static Atom CLIPBOARD, TARGETS, MULTIPLE, SAVE_TARGETS, UTF8_STRING, ATOM_PAIR, OTHER;
static Atom PROPS[4];

static const uint8_t* sp;
static size_t sn;
static int next_u8(void) { if (!sn) return 0; sn--; return *sp++; }

static Atom pick_target(void)
{
    switch (next_u8() % 8)
    {
    case 0: return MULTIPLE;
    case 1: return TARGETS;
    case 2: return SAVE_TARGETS;
    case 3: return UTF8_STRING;
    case 4: return XA_STRING;
    case 5: return OTHER;
    case 6: return ATOM_PAIR;
    default: return MULTIPLE;
    }
}

// An atom for the target half of an ATOM_PAIR entry: data GLFW compares, so None is allowed.
static Atom pick_pair_target(void)
{
    switch (next_u8() % 6)
    {
    case 0: case 1: return UTF8_STRING;
    case 2: return XA_STRING;
    case 3: return TARGETS;
    case 4: return OTHER;
    default: return None;
    }
}

static Atom pick_prop(void) { return PROPS[next_u8() & 3]; }

// Writes the requestor's ATOM_PAIR property for a MULTIPLE request: usually of type ATOM_PAIR
// (which GLFW asks for), sometimes another type (GLFW then reads nothing); format 32 holds
// picked atom pairs with an input-chosen, possibly odd, item count; formats 8 and 16 hold raw
// input bytes, which GLFW reads as an array of Atom whatever the format.
static void put_atom_pairs(Atom prop)
{
    int b = next_u8();
    Atom type = (b & 7) == 7 ? XA_ATOM : ATOM_PAIR;
    int format = (b >> 3) % 3 == 0 ? 32 : (b >> 3) % 3 == 1 ? 8 : 16;
    int n = next_u8() % 17;
    if (format == 32)
    {
        long v[16];
        for (int i = 0; i < n; i++)
            v[i] = (long) ((i & 1) ? pick_prop() : pick_pair_target());
        XChangeProperty(rdpy, rwin, prop, type, 32, PropModeReplace, (unsigned char*) v, n);
    }
    else if (format == 16)
    {
        short v[16];
        for (int i = 0; i < n; i++)
            v[i] = (short) (next_u8() | next_u8() << 8);
        XChangeProperty(rdpy, rwin, prop, type, 16, PropModeReplace, (unsigned char*) v, n);
    }
    else
    {
        unsigned char v[16];
        for (int i = 0; i < n; i++)
            v[i] = (unsigned char) next_u8();
        XChangeProperty(rdpy, rwin, prop, type, 8, PropModeReplace, v, n);
    }
}

static void pump(void)
{
    for (int round = 0; round < 2; round++)
    {
        XSync(rdpy, False);
        XSync(gdpy, False);
        glfwPollEvents();
        XSync(rdpy, False);
        while (XPending(rdpy))
        {
            XEvent ev;
            XNextEvent(rdpy, &ev);   // SelectionNotify replies; nothing to do with them
        }
    }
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
        fprintf(stderr, "fuzz_x11_selection_owner: glfwInit (X11) failed; is Xvfb installed?\n");
        abort();
    }
    gdpy = glfwGetX11Display();

    rdpy = XOpenDisplay(NULL);
    if (!rdpy)
        abort();
    rwin = XCreateSimpleWindow(rdpy, DefaultRootWindow(rdpy), 0, 0, 1, 1, 0, 0, 0);
    CLIPBOARD = XInternAtom(rdpy, "CLIPBOARD", False);
    TARGETS = XInternAtom(rdpy, "TARGETS", False);
    MULTIPLE = XInternAtom(rdpy, "MULTIPLE", False);
    SAVE_TARGETS = XInternAtom(rdpy, "SAVE_TARGETS", False);
    UTF8_STRING = XInternAtom(rdpy, "UTF8_STRING", False);
    ATOM_PAIR = XInternAtom(rdpy, "ATOM_PAIR", False);
    OTHER = XInternAtom(rdpy, "MAYHEM_OTHER_TYPE", False);
    PROPS[0] = XInternAtom(rdpy, "MAYHEM_PROP_A", False);
    PROPS[1] = XInternAtom(rdpy, "MAYHEM_PROP_B", False);
    PROPS[2] = XInternAtom(rdpy, "MAYHEM_PROP_C", False);
    PROPS[3] = XInternAtom(rdpy, "MAYHEM_PROP_D", False);
    XSync(rdpy, False);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    sp = data;
    sn = size;

    // The string GLFW serves: the input's next len bytes, NUL-terminated (the API takes a C string).
    int b0 = next_u8();
    size_t len = (size_t) next_u8();
    if (len > sn)
        len = sn;
    char* str = malloc(len + 1);
    if (!str)
        abort();
    memcpy(str, sp, len);
    str[len] = '\0';
    sp += len; sn -= len;
    Atom selection = (b0 & 1) ? XA_PRIMARY : CLIPBOARD;
    if (selection == XA_PRIMARY)
        glfwSetX11SelectionString(str);
    else
        glfwSetClipboardString(NULL, str);
    free(str);
    XSync(gdpy, False);

    int requests = 1 + ((b0 >> 1) & 7);
    for (int r = 0; r < requests && sn; r++)
    {
        Atom target = pick_target();
        int b = next_u8();
        Atom prop = (b & 7) == 7 ? None : PROPS[b & 3];   // None: a legacy requestor
        if (target == MULTIPLE && prop != None)
            put_atom_pairs(prop);
        XConvertSelection(rdpy, selection, target, prop, rwin, CurrentTime);
        pump();
    }

    for (int i = 0; i < 4; i++)
        XDeleteProperty(rdpy, rwin, PROPS[i]);
    XSync(rdpy, False);
    return 0;
}
