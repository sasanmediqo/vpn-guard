#include <sys/socket.h>
#include <sys/wait.h>
#include <errno.h>
#include <poll.h>
#include <spawn.h>
#include <unistd.h>

extern char **environ;

int main(void) {
    int route = socket(PF_ROUTE, SOCK_RAW, 0);
    for (;;) {
        pid_t child;
        char path[] = "/usr/local/sbin/vpn-guard";
        char command[] = "reconcile";
        char *args[] = {path, command, NULL};
        if (posix_spawn(&child, path, NULL, NULL, args, environ) == 0) {
            while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        }
        struct pollfd watch = {.fd = route, .events = POLLIN};
        if (poll(&watch, 1, 5000) > 0) {
            char buffer[8192];
            (void)read(route, buffer, sizeof(buffer));
            usleep(250000);
        }
    }
}
