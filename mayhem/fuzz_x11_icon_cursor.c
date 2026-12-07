// Fuzz the X11 backend's image conversion paths: glfwSetWindowIcon (_glfwSetWindowIconX11,
// _NET_WM_ICON packing) and glfwCreateCursor (_glfwCreateNativeCursorX11, Xcursor image).
// An app passes these pixels on from icon/cursor files it loads, so the pixel data and sizes are
// untrusted. Needs an X server: LLVMFuzzerInitialize starts a private Xvfb (once per process)
// and opens one hidden window that every input reuses; each input replaces the icon set and
// creates/destroys its own cursors, so no input leaves state behind for the next.
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "xvfb_helper.h"

static GLFWwindow* win;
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
        fprintf(stderr, "fuzz_x11_icon_cursor: glfwInit (X11) failed; is Xvfb installed?\n");
        abort();
    }
    glfwWindowHint(GLFW_CLIENT_API, GLFW_NO_API);
    glfwWindowHint(GLFW_VISIBLE, GLFW_FALSE);
    win = glfwCreateWindow(64, 64, "fuzz", NULL, NULL);
    if (!win)
    {
        fprintf(stderr, "fuzz_x11_icon_cursor: glfwCreateWindow failed\n");
        abort();
    }
    return 0;
}

typedef struct { const uint8_t* p; size_t n; } Reader;
static int rd_u8(Reader* r) { if (!r->n) return 0; r->n--; return *r->p++; }

static unsigned char* rd_image(Reader* r, GLFWimage* img)
{
    img->width = 1 + rd_u8(r) % 64;
    img->height = 1 + rd_u8(r) % 64;
    size_t len = (size_t) img->width * (size_t) img->height * 4;
    unsigned char* px = calloc(len, 1);
    if (!px) abort();
    // Tile the remaining input over the pixel buffer (exactly w*h*4 bytes, as glfw3.h requires).
    if (r->n)
        for (size_t i = 0; i < len; i++) px[i] = r->p[i % r->n];
    size_t take = len < r->n ? len : r->n;
    r->p += take; r->n -= take;
    img->pixels = px;
    return px;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Reader r = { data, size };
    GLFWimage imgs[4];
    unsigned char* px[4] = { 0 };
    int mode = rd_u8(&r);
    int count = mode % 5;

    for (int i = 0; i < count; i++)
        px[i] = rd_image(&r, &imgs[i]);
    glfwSetWindowIcon(win, count, count ? imgs : NULL);

    if (count)
    {
        int xhot = rd_u8(&r) % imgs[0].width, yhot = rd_u8(&r) % imgs[0].height;
        GLFWcursor* c = glfwCreateCursor(&imgs[0], xhot, yhot);
        if (c)
        {
            glfwSetCursor(win, c);
            glfwSetCursor(win, NULL);
            glfwDestroyCursor(c);
        }
    }
    for (int i = 0; i < count; i++)
        free(px[i]);
    glfwPollEvents();
    return 0;
}
