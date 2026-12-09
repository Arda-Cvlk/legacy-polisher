#pragma once

class LegacyText
{
public:
    void copy(char *destination, const char *source)
    {
        strcpy(destination, source);
    }

    void append(char *destination, const char *source)
    {
        strcat(destination, source);
    }
};
