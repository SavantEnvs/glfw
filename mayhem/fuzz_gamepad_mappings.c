// Fuzz glfwUpdateGamepadMappings (SDL_GameControllerDB text parser, src/input.c parseMapping)
// on GLFW's built-in Null platform (headless). The library is initialised and terminated for
// every input so the global mapping table (which accumulates across calls) never carries state
// from one input to the next.
#define GLFW_INCLUDE_NONE
#include <GLFW/glfw3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void on_error(int code, const char* desc) { (void) code; (void) desc; }

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // The API takes a NUL-terminated string (glfw3.h: "@param[in] string The string
    // containing the gamepad mappings").
    char* str = malloc(size + 1);
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    glfwSetErrorCallback(on_error);
#ifdef GLFW_PLATFORM
    glfwInitHint(GLFW_PLATFORM, GLFW_PLATFORM_NULL);
#endif
    if (!glfwInit())
    {
        free(str);
        return 0;
    }

    glfwUpdateGamepadMappings(str);
    for (int jid = GLFW_JOYSTICK_1; jid <= GLFW_JOYSTICK_LAST; jid++)
    {
        if (glfwJoystickIsGamepad(jid))
        {
            GLFWgamepadstate state;
            (void) glfwGetGamepadName(jid);
            (void) glfwGetGamepadState(jid, &state);
        }
    }
    // Feed it a second time so the "replace an existing mapping" path is exercised too.
    glfwUpdateGamepadMappings(str);

    glfwTerminate();
    free(str);
    return 0;
}
