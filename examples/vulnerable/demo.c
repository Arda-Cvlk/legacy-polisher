#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

struct session {
    char host[256];
    char name[32];
};

static void configure(struct session *cfg)
{
    strcpy(cfg->host, "localhost");
    strcpy(cfg->name, "demo");
}


void variadic_scan(const char *text, va_list args)
{
    char small[32];

    vscanf("%s", args);
    vfscanf(stdin, "%s", args);
    vsscanf(text, "%s", args);
    wvsprintfA(small, "%s", args);
    _vstprintf(small, "%s", args);
}

void windows_legacy(void)
{
    char small[8];
    wchar_t wide[8];

    lstrcpyA(small, "message");
    lstrcatA(small, "!");
    wsprintfA(small, "%s", "message");
    _tcscpy(small, "message");
    _tcscat(small, "!");
    _stprintf(small, "%s", "message");
    lstrcpyW(wide, L"message");
}

int main(void)
{
    char name[32];
    char message[64];
    char *copy = malloc(16);
    int value;

    if (copy == NULL) {
        return 1;
    }

    printf("Name: ");
    gets(name);

    strcpy(message, "Hello, ");
    strcat(message, name);
    sprintf(message, "Hello, %s", name);
    strncpy(copy, name, 16);
    memcpy(copy, name, strlen(name));

    value = atoi(name);
    srand(1);
    printf("%d %d\n", value, rand());
    srandom(1);
    printf("%ld %f\n", random(), drand48());

    free(copy);
    return 0;
}
