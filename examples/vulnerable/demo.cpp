#include <cstdio>
#include <cstdlib>
#include <cstring>

void copy_name(char *destination, const char *source)
{
    std::strcpy(destination, source);
    std::strcat(destination, "!");
    std::sprintf(destination, "%s", source);
}

int main()
{
    char buffer[16];

    std::strncpy(buffer, "legacy", sizeof buffer);
    return std::atoi(buffer);
}
