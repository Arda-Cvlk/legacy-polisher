#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

    free(copy);
    return 0;
}
