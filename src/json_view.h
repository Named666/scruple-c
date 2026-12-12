#ifndef XSL_JSON_VIEW_H
#define XSL_JSON_VIEW_H
#include "rpc_json.h"

/* Borrowed, syntax-checked spans. No source bytes are copied or retained. */
typedef XslRpcText XslJsonView;
/* Decode one complete string as UTF-8. NULL/zero is a size query.
 * The byte count excludes the terminator and may include embedded NUL. */
int xsl_json_utf8(XslJsonView, char *, size_t, size_t *);
int xsl_json_object(const unsigned char *, size_t, XslJsonView *);
int xsl_json_fields(XslJsonView, const char *const names[], XslJsonView fields[], size_t);
/* Initialize with a checked array; next returns 1=item, 0=end, -1=invalid. */
typedef struct { const unsigned char *p, *end; } XslJsonArray;
int xsl_json_array(XslJsonView, XslJsonArray *);
int xsl_json_next(XslJsonArray *, XslJsonView *);
/* Iterate validated object members. Keys are borrowed JSON string spans. */
typedef struct { const unsigned char *p, *end; } XslJsonMembers;
int xsl_json_members(XslJsonView, XslJsonMembers *);
int xsl_json_member_next(XslJsonMembers *, XslJsonView *key, XslJsonView *value);
int xsl_json_uint(XslJsonView, uint64_t *);
int xsl_json_bool(XslJsonView, int *);
int xsl_json_null(XslJsonView);
#endif
