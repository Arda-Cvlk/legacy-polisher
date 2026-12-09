// SPDX-License-Identifier: MPL-2.0

//! Compatibility shim generator.
//!
//! The shim has two layers:
//! 1. Checked wrappers for unsafe legacy APIs (`strcpy`, `sprintf`, ...).
//! 2. Optional portable fallbacks for legacy/POSIX APIs that are missing on
//!    some modern systems (`strlcpy`, `asprintf`, `getline`, ...).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::analyzer::Finding;

#[derive(Debug, Clone)]
pub struct ShimOptions {
    pub output_dir: PathBuf,
    pub prefix: String,
    pub include_compat: bool,
    pub force: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct ShimArtifacts {
    pub files: Vec<PathBuf>,
    pub detected: Vec<String>,
}

pub fn generate(findings: &[Finding], options: &ShimOptions) -> Result<ShimArtifacts> {
    validate_prefix(&options.prefix)?;

    let header_name = format!("{}_shim.h", options.prefix);
    let source_name = format!("{}_shim.c", options.prefix);
    let files = vec![
        options.output_dir.join(&header_name),
        options.output_dir.join(&source_name),
        options.output_dir.join("README.md"),
    ];

    if !options.force {
        for path in &files {
            if path.exists() {
                bail!(
                    "refusing to overwrite existing file: {} (use --force)",
                    path.display()
                );
            }
        }
    }

    let detected = detected_functions(findings);
    let header = render_header(&options.prefix, options.include_compat);
    let source = render_source(&options.prefix, options.include_compat);
    let readme = render_readme(
        &options.prefix,
        options.include_compat,
        &detected,
        &header_name,
        &source_name,
    );

    if !options.dry_run {
        fs::create_dir_all(&options.output_dir).with_context(|| {
            format!(
                "failed to create shim directory: {}",
                options.output_dir.display()
            )
        })?;
        write_file(&files[0], &header)?;
        write_file(&files[1], &source)?;
        write_file(&files[2], &readme)?;
    }

    Ok(ShimArtifacts { files, detected })
}

fn detected_functions(findings: &[Finding]) -> Vec<String> {
    let mut functions = BTreeSet::new();
    for finding in findings {
        if finding.shim.is_some() {
            functions.insert(finding.function.clone());
        }
    }
    functions.into_iter().collect()
}

fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty() {
        bail!("shim prefix cannot be empty");
    }

    let mut characters = prefix.chars();
    let first = characters.next().expect("prefix is not empty");
    if !(first.is_ascii_alphabetic() || first == '_') {
        bail!("shim prefix must start with an ASCII letter or underscore: {prefix}");
    }

    if !prefix
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        bail!("shim prefix may contain only ASCII letters, digits, and underscores: {prefix}");
    }

    Ok(())
}

fn write_file(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))
}

fn render_header(prefix: &str, include_compat: bool) -> String {
    let guard = format!("{}_LEGACY_POLISHER_SHIM_H", prefix.to_ascii_uppercase());
    let macro_name = format!("{}_ENABLE_COMPAT_MACROS", prefix.to_ascii_uppercase());

    let compat_declarations = if include_compat {
        HEADER_COMPAT_DECLARATIONS.replace("@@PREFIX@@", prefix)
    } else {
        String::new()
    };
    let compat_macros = if include_compat {
        HEADER_COMPAT_MACROS
            .replace("@@PREFIX@@", prefix)
            .replace("@@MACRO@@", &macro_name)
    } else {
        String::new()
    };

    HEADER_CORE
        .replace("@@GUARD@@", &guard)
        .replace("@@PREFIX@@", prefix)
        .replace("@@COMPAT_DECLARATIONS@@", &compat_declarations)
        .replace("@@COMPAT_MACROS@@", &compat_macros)
}

fn render_source(prefix: &str, include_compat: bool) -> String {
    let header_name = format!("{prefix}_shim.h");
    let compat_implementation = if include_compat {
        COMPAT_SOURCE.replace("@@PREFIX@@", prefix)
    } else {
        String::new()
    };

    CORE_SOURCE
        .replace("@@HEADER@@", &header_name)
        .replace("@@PREFIX@@", prefix)
        .replace("@@COMPAT_IMPLEMENTATION@@", &compat_implementation)
}

fn render_readme(
    prefix: &str,
    include_compat: bool,
    detected: &[String],
    header_name: &str,
    source_name: &str,
) -> String {
    let macro_name = format!("{}_ENABLE_COMPAT_MACROS", prefix.to_ascii_uppercase());

    let detected_text = if detected.is_empty() {
        "No shim-backed legacy APIs were detected. The full wrapper set is still generated."
            .to_string()
    } else {
        let names = detected
            .iter()
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("The scan found call sites for: {names}.")
    };

    let compat_text = if include_compat {
        README_COMPAT
            .replace("@@PREFIX@@", prefix)
            .replace("@@MACRO@@", &macro_name)
            .replace("@@HEADER@@", header_name)
    } else {
        "Compatibility helpers were disabled with `--no-compat`.".to_string()
    };

    README_TEMPLATE
        .replace("@@PREFIX@@", prefix)
        .replace("@@HEADER@@", header_name)
        .replace("@@SOURCE@@", source_name)
        .replace("@@DETECTED@@", &detected_text)
        .replace("@@COMPAT@@", &compat_text)
}

const HEADER_CORE: &str = r##"/*
 * Legacy Polisher compatibility shim.
 *
 * Checked wrappers for unsafe C string and memory APIs, plus optional
 * portable fallbacks for legacy/POSIX functions.
 *
 * Return values:
 *   - @@PREFIX@@_strcpy, @@PREFIX@@_strcat, @@PREFIX@@_sprintf,
 *     @@PREFIX@@_vsprintf: 0 or a non-negative count on success, -1 on
 *     truncation or invalid arguments.
 *   - @@PREFIX@@_strncpy: number of characters copied (always terminated).
 *   - @@PREFIX@@_gets: destination pointer, or NULL on end of input/error.
 *   - @@PREFIX@@_memcpy: 0 on success, -1 when the destination is too small.
 */
#ifndef @@GUARD@@
#define @@GUARD@@

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

int @@PREFIX@@_strcpy(char *dst, size_t dst_size, const char *src);
int @@PREFIX@@_strcat(char *dst, size_t dst_size, const char *src);
int @@PREFIX@@_sprintf(char *dst, size_t dst_size, const char *format, ...);
int @@PREFIX@@_vsprintf(char *dst, size_t dst_size, const char *format, va_list args);
size_t @@PREFIX@@_strncpy(char *dst, size_t dst_size, const char *src, size_t count);
char *@@PREFIX@@_gets(char *dst, size_t dst_size);
int @@PREFIX@@_memcpy(void *dst, size_t dst_size, const void *src, size_t count);

@@COMPAT_DECLARATIONS@@

#ifdef __cplusplus
}
#endif

@@COMPAT_MACROS@@

#endif /* @@GUARD@@ */
"##;

const HEADER_COMPAT_DECLARATIONS: &str = r##"/*
 * Portable fallbacks for legacy/POSIX APIs. These are opt-in through the
 * compatibility macros below or by calling the functions directly.
 */
size_t @@PREFIX@@_compat_strlcpy(char *dst, const char *src, size_t size);
size_t @@PREFIX@@_compat_strlcat(char *dst, const char *src, size_t size);
int @@PREFIX@@_compat_asprintf(char **strp, const char *format, ...);
int @@PREFIX@@_compat_vasprintf(char **strp, const char *format, va_list args);
ptrdiff_t @@PREFIX@@_compat_getline(char **lineptr, size_t *n, FILE *stream);
char *@@PREFIX@@_compat_index(const char *text, int character);
char *@@PREFIX@@_compat_rindex(const char *text, int character);
void @@PREFIX@@_compat_bcopy(const void *src, void *dst, size_t length);
void @@PREFIX@@_compat_bzero(void *dst, size_t length);
int @@PREFIX@@_compat_bcmp(const void *left, const void *right, size_t length);
"##;

const HEADER_COMPAT_MACROS: &str = r##"/*
 * Define @@MACRO@@ before including this header to map legacy/POSIX names to
 * the portable fallbacks. Existing system declarations are respected when the
 * usual HAVE_* feature macros are defined.
 */
#if defined(@@MACRO@@)
#  if !defined(HAVE_STRLCPY) && !defined(strlcpy)
#    define strlcpy @@PREFIX@@_compat_strlcpy
#    define strlcat @@PREFIX@@_compat_strlcat
#  endif
#  if !defined(HAVE_ASPRINTF) && !defined(asprintf)
#    define asprintf @@PREFIX@@_compat_asprintf
#    define vasprintf @@PREFIX@@_compat_vasprintf
#  endif
#  if !defined(HAVE_GETLINE) && !defined(getline)
#    define getline @@PREFIX@@_compat_getline
#  endif
#  if !defined(HAVE_BCOPY) && !defined(bcopy)
#    define bcopy @@PREFIX@@_compat_bcopy
#    define bzero @@PREFIX@@_compat_bzero
#    define bcmp @@PREFIX@@_compat_bcmp
#  endif
#  if !defined(HAVE_INDEX) && !defined(index)
#    define index @@PREFIX@@_compat_index
#    define rindex @@PREFIX@@_compat_rindex
#  endif
#endif
"##;

const CORE_SOURCE: &str = r##"#include "@@HEADER@@"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int @@PREFIX@@_strcpy(char *dst, size_t dst_size, const char *src)
{
    int written;

    if (dst == NULL || src == NULL || dst_size == 0) {
        return -1;
    }

    written = snprintf(dst, dst_size, "%s", src);
    if (written < 0 || (size_t)written >= dst_size) {
        dst[dst_size - 1] = '\0';
        return -1;
    }

    return 0;
}

int @@PREFIX@@_strcat(char *dst, size_t dst_size, const char *src)
{
    size_t used = 0;
    int written;

    if (dst == NULL || src == NULL || dst_size == 0) {
        return -1;
    }

    while (used < dst_size && dst[used] != '\0') {
        used++;
    }
    if (used == dst_size) {
        dst[dst_size - 1] = '\0';
        return -1;
    }

    written = snprintf(dst + used, dst_size - used, "%s", src);
    if (written < 0 || (size_t)written >= dst_size - used) {
        return -1;
    }

    return 0;
}

int @@PREFIX@@_sprintf(char *dst, size_t dst_size, const char *format, ...)
{
    va_list args;
    int result;

    if (dst == NULL || format == NULL || dst_size == 0) {
        return -1;
    }

    va_start(args, format);
    result = vsnprintf(dst, dst_size, format, args);
    va_end(args);

    if (result < 0 || (size_t)result >= dst_size) {
        return -1;
    }

    return result;
}

int @@PREFIX@@_vsprintf(char *dst, size_t dst_size, const char *format, va_list args)
{
    int result;

    if (dst == NULL || format == NULL || dst_size == 0) {
        return -1;
    }

    result = vsnprintf(dst, dst_size, format, args);
    if (result < 0 || (size_t)result >= dst_size) {
        return -1;
    }

    return result;
}

size_t @@PREFIX@@_strncpy(char *dst, size_t dst_size, const char *src, size_t count)
{
    size_t limit;
    size_t index = 0;

    if (dst == NULL || dst_size == 0) {
        return 0;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0;
    }

    limit = count < dst_size - 1 ? count : dst_size - 1;
    while (index < limit && src[index] != '\0') {
        dst[index] = src[index];
        index++;
    }
    dst[index] = '\0';

    return index;
}

char *@@PREFIX@@_gets(char *dst, size_t dst_size)
{
    size_t length;
    int capacity;

    if (dst == NULL || dst_size == 0) {
        return NULL;
    }

    capacity = dst_size > (size_t)INT_MAX ? INT_MAX : (int)dst_size;
    if (fgets(dst, capacity, stdin) == NULL) {
        return NULL;
    }

    length = strlen(dst);
    if (length > 0 && dst[length - 1] == '\n') {
        dst[--length] = '\0';
    }
    if (length > 0 && dst[length - 1] == '\r') {
        dst[--length] = '\0';
    }

    return dst;
}

int @@PREFIX@@_memcpy(void *dst, size_t dst_size, const void *src, size_t count)
{
    if (count == 0) {
        return 0;
    }
    if (dst == NULL || src == NULL || count > dst_size) {
        return -1;
    }

    memcpy(dst, src, count);
    return 0;
}

@@COMPAT_IMPLEMENTATION@@
"##;

const COMPAT_SOURCE: &str = r##"#ifndef va_copy
#  define va_copy(destination, source) ((destination) = (source))
#endif

static size_t @@PREFIX@@__strnlen(const char *text, size_t max_length)
{
    size_t length = 0;

    while (length < max_length && text[length] != '\0') {
        length++;
    }

    return length;
}

size_t @@PREFIX@@_compat_strlcpy(char *dst, const char *src, size_t size)
{
    size_t source_length;
    size_t copy_length;

    if (src == NULL) {
        return 0;
    }

    source_length = strlen(src);
    if (dst == NULL || size == 0) {
        return source_length;
    }

    copy_length = source_length >= size ? size - 1 : source_length;
    memcpy(dst, src, copy_length);
    dst[copy_length] = '\0';

    return source_length;
}

size_t @@PREFIX@@_compat_strlcat(char *dst, const char *src, size_t size)
{
    size_t destination_length;
    size_t source_length;
    size_t copy_length;

    if (src == NULL) {
        return 0;
    }

    source_length = strlen(src);
    if (dst == NULL || size == 0) {
        return source_length;
    }

    destination_length = @@PREFIX@@__strnlen(dst, size);
    if (destination_length == size) {
        return size + source_length;
    }

    copy_length = size - destination_length - 1;
    if (copy_length > source_length) {
        copy_length = source_length;
    }

    memcpy(dst + destination_length, src, copy_length);
    dst[destination_length + copy_length] = '\0';

    return destination_length + source_length;
}

int @@PREFIX@@_compat_vasprintf(char **strp, const char *format, va_list args)
{
    va_list copy;
    int needed;
    char *buffer;

    if (strp == NULL || format == NULL) {
        return -1;
    }

    *strp = NULL;
    va_copy(copy, args);
    needed = vsnprintf(NULL, 0, format, copy);
    va_end(copy);

    if (needed < 0) {
        return -1;
    }

    buffer = (char *)malloc((size_t)needed + 1);
    if (buffer == NULL) {
        return -1;
    }

    if (vsnprintf(buffer, (size_t)needed + 1, format, args) < 0) {
        free(buffer);
        return -1;
    }

    *strp = buffer;
    return needed;
}

int @@PREFIX@@_compat_asprintf(char **strp, const char *format, ...)
{
    va_list args;
    int result;

    va_start(args, format);
    result = @@PREFIX@@_compat_vasprintf(strp, format, args);
    va_end(args);

    return result;
}

ptrdiff_t @@PREFIX@@_compat_getline(char **lineptr, size_t *n, FILE *stream)
{
    size_t length = 0;
    int character = EOF;

    if (lineptr == NULL || n == NULL || stream == NULL) {
        return -1;
    }

    if (*lineptr == NULL || *n == 0) {
        *n = 128;
        *lineptr = (char *)malloc(*n);
        if (*lineptr == NULL) {
            *n = 0;
            return -1;
        }
    }

    while ((character = fgetc(stream)) != EOF) {
        if (length + 1 >= *n) {
            size_t new_size = *n * 2;
            char *new_buffer;

            if (new_size <= *n) {
                return -1;
            }

            new_buffer = (char *)realloc(*lineptr, new_size);
            if (new_buffer == NULL) {
                return -1;
            }

            *lineptr = new_buffer;
            *n = new_size;
        }

        (*lineptr)[length++] = (char)character;
        if (character == '\n') {
            break;
        }
    }

    if (length == 0 && character == EOF) {
        return -1;
    }

    (*lineptr)[length] = '\0';
    return (ptrdiff_t)length;
}

char *@@PREFIX@@_compat_index(const char *text, int character)
{
    return (char *)strchr(text, character);
}

char *@@PREFIX@@_compat_rindex(const char *text, int character)
{
    return (char *)strrchr(text, character);
}

void @@PREFIX@@_compat_bcopy(const void *src, void *dst, size_t length)
{
    if (src == NULL || dst == NULL) {
        return;
    }

    memmove(dst, src, length);
}

void @@PREFIX@@_compat_bzero(void *dst, size_t length)
{
    if (dst == NULL) {
        return;
    }

    memset(dst, 0, length);
}

int @@PREFIX@@_compat_bcmp(const void *left, const void *right, size_t length)
{
    if (left == NULL || right == NULL) {
        return 0;
    }

    return memcmp(left, right, length);
}
"##;

const README_TEMPLATE: &str = r##"# Legacy Polisher Compatibility Shim

Generated by `legacy-polisher`.

## Generated files

- `@@HEADER@@` - checked wrappers and optional compatibility declarations.
- `@@SOURCE@@` - implementation of the wrappers.

## Build

Linux and macOS:

```sh
cc -std=c11 -Wall -Wextra -c @@SOURCE@@
ar rcs lib@@PREFIX@@_shim.a @@PREFIX@@_shim.o
```

Windows (Visual Studio 2019 16.8 or newer):

```bat
cl /nologo /W4 /std:c11 /c @@SOURCE@@
```

## Use

```c
#include "@@HEADER@@"

char buffer[64];
if (@@PREFIX@@_strcpy(buffer, sizeof buffer, input) != 0) {
    /* Handle truncation. */
}
```

## Detected legacy APIs

@@DETECTED@@

## Compatibility helpers

@@COMPAT@@

## Notes

- The checked wrappers make truncation explicit; they do not validate application data.
- Replace unsafe call sites instead of only linking the shim.
- `@@PREFIX@@_strcpy`, `@@PREFIX@@_strcat`, `@@PREFIX@@_sprintf`, and `@@PREFIX@@_vsprintf` return `-1` on truncation or invalid arguments.
- `@@PREFIX@@_strncpy` returns the number of characters copied.
- `@@PREFIX@@_gets` returns the destination pointer or `NULL` on end of input/error.
- `@@PREFIX@@_memcpy` returns `0` on success and `-1` when the destination is too small.
- `@@PREFIX@@_compat_getline` returns `ptrdiff_t`, which keeps the shim portable across POSIX and Windows C toolchains.
- The shim requires a C11-capable compiler; MSVC 2015 or newer provides the required `snprintf`/`vsnprintf` support.
"##;

const README_COMPAT: &str = r##"The shim provides portable fallbacks for legacy/POSIX APIs:

- `@@PREFIX@@_compat_strlcpy`, `@@PREFIX@@_compat_strlcat`
- `@@PREFIX@@_compat_asprintf`, `@@PREFIX@@_compat_vasprintf`
- `@@PREFIX@@_compat_getline`
- `@@PREFIX@@_compat_index`, `@@PREFIX@@_compat_rindex`
- `@@PREFIX@@_compat_bcopy`, `@@PREFIX@@_compat_bzero`, `@@PREFIX@@_compat_bcmp`

To map standard names to these fallbacks, define `@@MACRO@@` before including the header:

```c
#define @@MACRO@@ 1
#include "@@HEADER@@"
```"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_prefixes() {
        assert!(validate_prefix("").is_err());
        assert!(validate_prefix("1lp").is_err());
        assert!(validate_prefix("lp-shim").is_err());
        assert!(validate_prefix("lp").is_ok());
        assert!(validate_prefix("_lp2").is_ok());
    }

    #[test]
    fn header_contains_checked_wrappers() {
        let header = render_header("lp", true);
        assert!(header.contains("lp_strcpy"));
        assert!(header.contains("lp_compat_strlcpy"));
        assert!(header.contains("LP_ENABLE_COMPAT_MACROS"));
    }

    #[test]
    fn generated_shim_avoids_posix_only_types() {
        let header = render_header("lp", true);
        let source = render_source("lp", true);
        assert!(header.contains("ptrdiff_t lp_compat_getline"));
        assert!(!header.contains("sys/types.h"));
        assert!(!header.contains("ssize_t"));
        assert!(!source.contains("ssize_t"));
    }

    #[test]
    fn no_compat_omits_compat_helpers() {
        let header = render_header("lp", false);
        assert!(!header.contains("lp_compat_strlcpy"));
        assert!(!header.contains("LP_ENABLE_COMPAT_MACROS"));
    }
}
