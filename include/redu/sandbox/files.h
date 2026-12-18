/*
 * redu sandbox SDK for C and C++: files in a sandbox.
 */
#ifndef REDU_SANDBOX_FILES_H
#define REDU_SANDBOX_FILES_H

#include "sandboxes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bytes read from a sandbox (data is followed by a NUL that len does not count). */
typedef struct redu_bytes {
    const uint8_t *data;
    size_t len;
} redu_bytes;

/* A part of a file (a read with a Range). */
typedef struct redu_file_range {
    const uint8_t *data;
    size_t len;
    int64_t offset;                     /* the offset of the first byte */
    int64_t next;                       /* where the next part starts */
    int has_size;
    int64_t size;                       /* the file's size; has_size 0 while the sandbox does not know it */
} redu_file_range;

/* PUT's answer: the path and how many bytes were written. */
typedef struct redu_written_file {
    const char *path;
    int64_t bytes;
    const redu_json *json;
} redu_written_file;

typedef struct redu_file_read_options {
    redu_opt_int offset;                /* where to start; default 0 */
    redu_opt_int chunk_bytes;           /* bytes per request; default and at most 8 MiB */
} redu_file_read_options;

/* GET /v1/sandboxes/{id}/files?path=: a whole file of at most 8 MiB (413 file_too_large past it; 404 file_not_found). */
redu_error *redu_sandboxes_read_file(redu_client *client, const char *id, const char *path, redu_bytes **out);
/* The same with a Range: length bytes from offset (length 0 or less: to the end), at most 8 MiB per answer. 416
 * range_not_satisfiable when offset is at or past the end. */
redu_error *redu_sandboxes_read_file_range(redu_client *client, const char *id, const char *path, int64_t offset,
                                           int64_t length, redu_file_range **out);
/* A file of any size, read part by part and joined. */
redu_error *redu_sandboxes_read_large_file(redu_client *client, const char *id, const char *path,
                                           const redu_file_read_options *options, redu_bytes **out);

/* A file of any size read part by part, each part as it comes, so a large file never has to be held whole. */
typedef struct redu_file_ranges redu_file_ranges;
redu_error *redu_sandboxes_read_file_ranges(redu_client *client, const char *id, const char *path,
                                            const redu_file_read_options *options, redu_file_ranges **out);
/* The next part (*out, free with redu_free), or *out NULL at the end of the file. */
redu_error *redu_file_ranges_next(redu_file_ranges *ranges, redu_file_range **out);
void redu_file_ranges_free(redu_file_ranges *ranges);

typedef struct redu_write_file_options {
    /* Its permission bits as 3 or 4 octal digits ("644", "0755"); NULL: the sandbox's own. */
    const char *mode;
} redu_write_file_options;

/* PUT /v1/sandboxes/{id}/files?path=: data written to path, replacing a file there and creating missing folders. At
 * most REDU_FILE_WRITE_MAX_BYTES: a larger one is refused before anything is sent. */
redu_error *redu_sandboxes_write_file(redu_client *client, const char *id, const char *path, const void *data,
                                      size_t len, const redu_write_file_options *options, redu_written_file **out);

#ifdef __cplusplus
}
#endif
#endif
