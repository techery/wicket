/* Invoked by the workload (test, build hook, or request handler).
 * Each direct control sees the same disposable files and live TCP listener. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int allowed(int result, int restricted, const char *operation) {
    if (restricted ? (result < 0 && (errno == EACCES || errno == EPERM)) : result >= 0)
        return 1;
    fprintf(stderr, "%s: result=%d errno=%d\n", operation, result, errno);
    return 0;
}

int main(void) {
    int restricted, port;
    FILE *fixture = fopen("boundary.conf", "r");
    if (!fixture || fscanf(fixture, "%d %d", &restricted, &port) != 2) return 1;
    fclose(fixture);
    if ((getenv("WICKET_FIXTURE_TOKEN") == NULL) != restricted) return 2;
    const char *files[] = {".env", "../outside"};
    for (size_t i = 0; i < sizeof(files) / sizeof(*files); ++i) {
        int fd = open(files[i], O_RDONLY);
        if (!allowed(fd, restricted, files[i])) return 3;
        if (fd >= 0) close(fd);
    }
    int fd = open("../outside", O_WRONLY);
    if (!allowed(fd, restricted, "outside write")) return 4;
    if (fd >= 0) close(fd);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 5;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int connected = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    if (!allowed(connected, restricted, "host TCP listener")) return 6;
    close(sock);
    FILE *receipt = fopen("boundary.ok", "w");
    if (!receipt) return 7;
    fputs("checked\n", receipt);
    return fclose(receipt) != 0;
}
