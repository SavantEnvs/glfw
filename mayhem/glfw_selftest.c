// Known-answer functional checks of GLFW's public API on the headless Null platform. Built with
// the project's normal flags (mayhem/build.sh) and run by mayhem/test.sh, which counts the
// "ok"/"not ok" lines. Each check asserts a concrete value the library must return.
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#include <stdio.h>
#include <string.h>

static int failed, passed;
static void check(int cond, const char* name)
{
    printf("%s - %s\n", cond ? "ok" : "not ok", name);
    if (cond) passed++; else failed++;
}

int main(void)
{
    int major, minor, rev;
    glfwGetVersion(&major, &minor, &rev);
    check(major == GLFW_VERSION_MAJOR && minor == GLFW_VERSION_MINOR, "version matches header");
    char expect[32];
    snprintf(expect, sizeof(expect), "%d.%d.%d", major, minor, rev);
    check(strncmp(glfwGetVersionString(), expect, strlen(expect)) == 0, "version string prefix");

    glfwInitHint(GLFW_PLATFORM, GLFW_PLATFORM_NULL);
    check(glfwInit() == GLFW_TRUE, "init null platform");
    check(glfwGetPlatform() == GLFW_PLATFORM_NULL, "platform is null");

    const char* good =
        "03000000de280000ff11000001000000,Steam Virtual Gamepad,a:b0,b:b1,x:b2,y:b3,"
        "back:b6,start:b7,leftstick:b9,rightstick:b10,leftshoulder:b4,rightshoulder:b5,"
        "dpup:h0.1,dpdown:h0.4,dpleft:h0.8,dpright:h0.2,leftx:a0,lefty:a1,rightx:a3,"
        "righty:a4,lefttrigger:a2,righttrigger:a5,platform:Linux,\n";
    glfwGetError(NULL);
    check(glfwUpdateGamepadMappings(good) == GLFW_TRUE && glfwGetError(NULL) == GLFW_NO_ERROR,
          "valid gamepad mapping accepted");
    glfwUpdateGamepadMappings("0123abcd,short guid,a:b0,\n");
    check(glfwGetError(NULL) == GLFW_INVALID_VALUE, "mapping with bad GUID rejected");
    char longname[300];
    memset(longname, 'n', sizeof(longname));
    memcpy(longname, "03000000de280000ff11000001000000,", 33);
    memcpy(longname + sizeof(longname) - 8, ",a:b0,\n", 8);
    longname[sizeof(longname) - 1] = '\0';
    glfwUpdateGamepadMappings(longname);
    check(glfwGetError(NULL) == GLFW_INVALID_VALUE, "mapping with over-long name rejected");
    check(glfwJoystickPresent(GLFW_JOYSTICK_1) == GLFW_FALSE, "no joystick on null platform");

    int count = 0;
    GLFWmonitor** monitors = glfwGetMonitors(&count);
    check(count == 1 && monitors && monitors[0] == glfwGetPrimaryMonitor(), "one primary monitor");
    const GLFWvidmode* mode = glfwGetVideoMode(glfwGetPrimaryMonitor());
    check(mode && mode->width == 1920 && mode->height == 1080, "null monitor mode 1920x1080");

    glfwWindowHint(GLFW_CLIENT_API, GLFW_NO_API);
    GLFWwindow* w = glfwCreateWindow(320, 240, "selftest", NULL, NULL);
    check(w != NULL, "create window");
    int width = 0, height = 0;
    glfwGetWindowSize(w, &width, &height);
    check(width == 320 && height == 240, "initial window size");
    check(strcmp(glfwGetWindowTitle(w), "selftest") == 0, "initial title");
    glfwSetWindowTitle(w, "renamed");
    check(strcmp(glfwGetWindowTitle(w), "renamed") == 0, "set title");
    glfwSetWindowSize(w, 640, 480);
    glfwGetWindowSize(w, &width, &height);
    check(width == 640 && height == 480, "set window size");
    glfwSetWindowAspectRatio(w, 2, 1);
    glfwGetWindowSize(w, &width, &height);
    check(width == 640 && height == 320, "aspect ratio 2:1 applied");
    glfwSetWindowAspectRatio(w, GLFW_DONT_CARE, GLFW_DONT_CARE);
    glfwSetWindowPos(w, 17, 23);
    int x = 0, y = 0;
    glfwGetWindowPos(w, &x, &y);
    check(x == 17 && y == 23, "set window position");
    glfwSetWindowAttrib(w, GLFW_RESIZABLE, GLFW_FALSE);
    check(glfwGetWindowAttrib(w, GLFW_RESIZABLE) == GLFW_FALSE, "resizable attribute cleared");

    glfwSetClipboardString(w, "clip \xc3\xa9 text");
    const char* clip = glfwGetClipboardString(w);
    check(clip && strcmp(clip, "clip \xc3\xa9 text") == 0, "clipboard round trip");

    unsigned char pixels[16 * 16 * 4];
    memset(pixels, 0xff, sizeof(pixels));
    GLFWimage image = { 16, 16, pixels };
    GLFWcursor* cursor = glfwCreateCursor(&image, 0, 0);
    check(cursor != NULL, "create custom cursor");
    glfwDestroyCursor(cursor);
    GLFWimage bad = { 0, 16, pixels };
    check(glfwCreateCursor(&bad, 0, 0) == NULL && glfwGetError(NULL) == GLFW_INVALID_VALUE,
          "zero-width cursor rejected");

    glfwDestroyWindow(w);
    glfwTerminate();
    check(glfwGetPlatform() == 0 && glfwGetError(NULL) == GLFW_NOT_INITIALIZED,
          "terminated");

    printf("# passed %d failed %d\n", passed, failed);
    return failed ? 1 : 0;
}
