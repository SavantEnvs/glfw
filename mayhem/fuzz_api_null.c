// Fuzz the platform-independent window/input/monitor API (src/window.c, input.c, monitor.c,
// init.c and the Null backend) with an operation sequence decoded from the input. Runs on
// GLFW's built-in headless Null platform. Every call stays inside the documented preconditions
// (valid handles, valid enums, images of exactly width*height*4 bytes), so anything that fires is
// a library bug, not API misuse. glfwInit/glfwTerminate per input: no state survives an input.
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const uint8_t* p; size_t n; } Reader;

static int rd_u8(Reader* r) { if (!r->n) return 0; r->n--; return *r->p++; }
static int rd_int(Reader* r, int lo, int hi)
{
    int a = rd_u8(r), b = rd_u8(r);
    if (a < 0) a = 0;
    if (b < 0) b = 0;
    unsigned v = ((unsigned) a << 8) | (unsigned) b;
    return lo + (int) (v % (unsigned) (hi - lo + 1));
}
// Returns a malloc'd NUL-terminated string of up to 'max' bytes taken from the input.
static char* rd_str(Reader* r, size_t max)
{
    size_t len = (size_t) rd_int(r, 0, (int) max);
    if (len > r->n) len = r->n;
    char* s = malloc(len + 1);
    if (!s) abort();
    memcpy(s, r->p, len);
    s[len] = '\0';
    r->p += len; r->n -= len;
    return s;
}
// Fills an image of fuzz-chosen size; pixels are exactly w*h*4 bytes (padded with input bytes
// or zeros), as glfw3.h requires.
static unsigned char* rd_image(Reader* r, GLFWimage* img)
{
    img->width = rd_int(r, 1, 48);
    img->height = rd_int(r, 1, 48);
    size_t len = (size_t) img->width * (size_t) img->height * 4;
    unsigned char* px = calloc(len, 1);
    if (!px) abort();
    size_t take = len < r->n ? len : r->n;
    memcpy(px, r->p, take);
    r->p += take; r->n -= take;
    img->pixels = px;
    return px;
}

static void on_error(int code, const char* desc) { (void) code; (void) desc; }

static const int window_hints[] = {
    GLFW_RESIZABLE, GLFW_VISIBLE, GLFW_DECORATED, GLFW_FOCUSED, GLFW_AUTO_ICONIFY, GLFW_FLOATING,
    GLFW_MAXIMIZED, GLFW_CENTER_CURSOR, GLFW_TRANSPARENT_FRAMEBUFFER, GLFW_FOCUS_ON_SHOW,
    GLFW_SCALE_TO_MONITOR, GLFW_RED_BITS, GLFW_GREEN_BITS, GLFW_BLUE_BITS, GLFW_ALPHA_BITS,
    GLFW_DEPTH_BITS, GLFW_STENCIL_BITS, GLFW_SAMPLES, GLFW_REFRESH_RATE, GLFW_DOUBLEBUFFER,
};
static const int settable_attribs[] = {
    GLFW_DECORATED, GLFW_RESIZABLE, GLFW_FLOATING, GLFW_AUTO_ICONIFY, GLFW_FOCUS_ON_SHOW,
    GLFW_MOUSE_PASSTHROUGH,
};
static const int query_attribs[] = {
    GLFW_FOCUSED, GLFW_ICONIFIED, GLFW_MAXIMIZED, GLFW_HOVERED, GLFW_VISIBLE, GLFW_RESIZABLE,
    GLFW_DECORATED, GLFW_FLOATING, GLFW_TRANSPARENT_FRAMEBUFFER, GLFW_CLIENT_API,
};
static const int cursor_shapes[] = {
    GLFW_ARROW_CURSOR, GLFW_IBEAM_CURSOR, GLFW_CROSSHAIR_CURSOR, GLFW_POINTING_HAND_CURSOR,
    GLFW_RESIZE_EW_CURSOR, GLFW_RESIZE_NS_CURSOR, GLFW_RESIZE_NWSE_CURSOR,
    GLFW_RESIZE_NESW_CURSOR, GLFW_RESIZE_ALL_CURSOR, GLFW_NOT_ALLOWED_CURSOR,
};
static const int cursor_modes[] = {
    GLFW_CURSOR_NORMAL, GLFW_CURSOR_HIDDEN, GLFW_CURSOR_DISABLED, GLFW_CURSOR_CAPTURED,
};
#define N(a) ((int) (sizeof(a) / sizeof((a)[0])))

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Reader r = { data, size };
    GLFWwindow* win = NULL;
    GLFWcursor* cursors[4] = { 0 };

    glfwSetErrorCallback(on_error);
#ifdef GLFW_PLATFORM
    glfwInitHint(GLFW_PLATFORM, GLFW_PLATFORM_NULL);
#endif
    if (!glfwInit())
        return 0;

    for (int steps = 0; r.n && steps < 256; steps++)
    {
        int op = rd_u8(&r) % 24;
        switch (op)
        {
        case 0: // (re)create window
        {
            if (win) { glfwDestroyWindow(win); win = NULL; }
            glfwDefaultWindowHints();
            glfwWindowHint(GLFW_CLIENT_API, GLFW_NO_API);
            int nh = rd_int(&r, 0, 6);
            for (int i = 0; i < nh; i++)
                glfwWindowHint(window_hints[rd_u8(&r) % N(window_hints)], rd_int(&r, -1, 64));
            char* title = rd_str(&r, 64);
            glfwWindowHintString(GLFW_X11_CLASS_NAME, title);
            int mon = rd_u8(&r) & 1;
            GLFWmonitor* m = mon ? glfwGetPrimaryMonitor() : NULL;
            win = glfwCreateWindow(rd_int(&r, 1, 2048), rd_int(&r, 1, 2048), title, m, NULL);
            free(title);
            break;
        }
        case 1:
            if (win) { char* t = rd_str(&r, 128); glfwSetWindowTitle(win, t); free(t); }
            break;
        case 2:
            if (win) glfwSetWindowSize(win, rd_int(&r, 1, 8192), rd_int(&r, 1, 8192));
            break;
        case 3:
            if (win) glfwSetWindowPos(win, rd_int(&r, -4096, 4096), rd_int(&r, -4096, 4096));
            break;
        case 4:
            if (win)
            {
                int a = rd_int(&r, -1, 4096), b = rd_int(&r, -1, 4096);
                int c = rd_int(&r, -1, 8192), d = rd_int(&r, -1, 8192);
                if (a == -1) a = GLFW_DONT_CARE;
                if (b == -1) b = GLFW_DONT_CARE;
                if (c == -1) c = GLFW_DONT_CARE;
                if (d == -1) d = GLFW_DONT_CARE;
                glfwSetWindowSizeLimits(win, a, b, c, d);
            }
            break;
        case 5:
            if (win)
            {
                int n = rd_int(&r, 0, 64), d = rd_int(&r, 0, 64);
                if (n == 0 || d == 0) glfwSetWindowAspectRatio(win, GLFW_DONT_CARE, GLFW_DONT_CARE);
                else glfwSetWindowAspectRatio(win, n, d);
            }
            break;
        case 6:
            if (win) glfwSetWindowOpacity(win, rd_u8(&r) / 255.f);
            break;
        case 7:
            if (win) glfwSetWindowAttrib(win, settable_attribs[rd_u8(&r) % N(settable_attribs)],
                                         rd_u8(&r) & 1);
            break;
        case 8:
            if (win) (void) glfwGetWindowAttrib(win, query_attribs[rd_u8(&r) % N(query_attribs)]);
            break;
        case 9: // window icon: 0..3 images
            if (win)
            {
                GLFWimage imgs[3];
                unsigned char* px[3] = { 0 };
                int count = rd_int(&r, 0, 3);
                for (int i = 0; i < count; i++) px[i] = rd_image(&r, &imgs[i]);
                glfwSetWindowIcon(win, count, count ? imgs : NULL);
                for (int i = 0; i < count; i++) free(px[i]);
            }
            break;
        case 10: // custom cursor
        {
            int slot = rd_u8(&r) & 3;
            GLFWimage img;
            unsigned char* px = rd_image(&r, &img);
            if (cursors[slot]) glfwDestroyCursor(cursors[slot]);
            cursors[slot] = glfwCreateCursor(&img, rd_int(&r, -4, 52), rd_int(&r, -4, 52));
            free(px);
            break;
        }
        case 11: // standard cursor
        {
            int slot = rd_u8(&r) & 3;
            if (cursors[slot]) glfwDestroyCursor(cursors[slot]);
            cursors[slot] = glfwCreateStandardCursor(cursor_shapes[rd_u8(&r) % N(cursor_shapes)]);
            break;
        }
        case 12:
            if (win) glfwSetCursor(win, cursors[rd_u8(&r) & 3]);
            break;
        case 13:
            if (win) glfwSetInputMode(win, GLFW_CURSOR, cursor_modes[rd_u8(&r) % N(cursor_modes)]);
            break;
        case 14:
            if (win)
            {
                static const int modes[] = { GLFW_STICKY_KEYS, GLFW_STICKY_MOUSE_BUTTONS,
                                             GLFW_LOCK_KEY_MODS, GLFW_RAW_MOUSE_MOTION };
                glfwSetInputMode(win, modes[rd_u8(&r) % N(modes)], rd_u8(&r) & 1);
            }
            break;
        case 15:
        {
            char* s = rd_str(&r, 512);
            glfwSetClipboardString(NULL, s);
            const char* back = glfwGetClipboardString(NULL);
            if (back && strcmp(back, s) != 0) abort();
            free(s);
            break;
        }
        case 16:
            (void) glfwGetKeyName(rd_int(&r, GLFW_KEY_SPACE, GLFW_KEY_LAST), 0);
            (void) glfwGetKeyScancode(rd_int(&r, GLFW_KEY_SPACE, GLFW_KEY_LAST));
            break;
        case 17:
        {
            GLFWmonitor* m = glfwGetPrimaryMonitor();
            if (m) glfwSetGamma(m, 0.1f + rd_u8(&r) / 25.f);
            break;
        }
        case 18:
        {
            GLFWmonitor* m = glfwGetPrimaryMonitor();
            if (m)
            {
                const GLFWgammaramp* cur = glfwGetGammaRamp(m);
                if (cur && cur->size)
                {
                    unsigned sz = cur->size;
                    unsigned short* ch = calloc((size_t) sz * 3, sizeof(unsigned short));
                    if (!ch) abort();
                    for (unsigned i = 0; i < sz * 3; i++) ch[i] = (unsigned short) (rd_u8(&r) * 257);
                    GLFWgammaramp ramp = { ch, ch + sz, ch + 2 * sz, sz };
                    glfwSetGammaRamp(m, &ramp);
                    free(ch);
                }
            }
            break;
        }
        case 19:
        {
            int count = 0;
            GLFWmonitor** ms = glfwGetMonitors(&count);
            for (int i = 0; i < count; i++)
            {
                int nm = 0;
                (void) glfwGetVideoModes(ms[i], &nm);
                (void) glfwGetVideoMode(ms[i]);
                (void) glfwGetMonitorName(ms[i]);
            }
            break;
        }
        case 20:
            if (win)
            {
                GLFWmonitor* m = (rd_u8(&r) & 1) ? glfwGetPrimaryMonitor() : NULL;
                glfwSetWindowMonitor(win, m, rd_int(&r, -100, 100), rd_int(&r, -100, 100),
                                     rd_int(&r, 1, 4096), rd_int(&r, 1, 4096),
                                     rd_int(&r, 0, 1) ? GLFW_DONT_CARE : rd_int(&r, 1, 240));
            }
            break;
        case 21:
            if (win)
            {
                switch (rd_u8(&r) % 6)
                {
                case 0: glfwIconifyWindow(win); break;
                case 1: glfwRestoreWindow(win); break;
                case 2: glfwMaximizeWindow(win); break;
                case 3: glfwShowWindow(win); break;
                case 4: glfwHideWindow(win); break;
                default: glfwFocusWindow(win); break;
                }
            }
            break;
        case 22:
            glfwPollEvents();
            break;
        default:
            if (win)
            {
                int w, h, x, y, l, t, rr, b;
                float sx, sy;
                glfwGetWindowSize(win, &w, &h);
                glfwGetFramebufferSize(win, &w, &h);
                glfwGetWindowPos(win, &x, &y);
                glfwGetWindowFrameSize(win, &l, &t, &rr, &b);
                glfwGetWindowContentScale(win, &sx, &sy);
                (void) glfwGetWindowTitle(win);
            }
            break;
        }
    }

    for (int i = 0; i < 4; i++)
        if (cursors[i]) glfwDestroyCursor(cursors[i]);
    if (win) glfwDestroyWindow(win);
    glfwTerminate();
    return 0;
}
