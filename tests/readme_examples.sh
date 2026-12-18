#!/bin/sh
# Every ```c and ```cpp block of README.md and docs/reference.md compiles and links against the library.
# Run: sh tests/readme_examples.sh <repo root> <static library> [extra flags]
#
# How a block is built (docs/reference.md says the same to its readers):
#  - A block that contains "int main(" is a whole program, built as it is.
#  - Any other block is a fragment: the body of a function, built with these in scope:
#      C:   redu_error *example(redu_client *client, const char *id)
#           with <redu/sandbox.h>, <inttypes.h>, <stdio.h>, <stdlib.h> and <string.h> included. The body may return an
#           error; "return NULL;" is added after it.
#      C++: void example(redu::Client &client, const std::string &id)
#           with <redu/sandbox.hpp>, <cstdio>, <cstring>, <iostream>, <string> and <vector> included.
#  - Each block starts with a #line directive, so a compiler message names the document and its line.
# Nothing is run: a block only has to build and link, with -Wall -Wextra -Werror.
root="$1"; lib="$2"; extra="$3"
dir=$(mktemp -d) || exit 2
trap 'rm -rf "$dir"' EXIT
for doc in README.md docs/reference.md; do
  [ -f "$root/$doc" ] || continue
  tag=$(printf '%s' "$doc" | tr '/.' '__')
  awk -v dir="$dir" -v tag="$tag" -v doc="$doc" '
    function emit(   f, whole) {
      f = dir "/" tag "_" start "." lang
      whole = index(body, "int main(") > 0
      if (!whole && lang == "c") {
        print "#include <redu/sandbox.h>\n#include <inttypes.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>" > f
        print "redu_error *example(redu_client *client, const char *id);" > f
        print "redu_error *example(redu_client *client, const char *id) {\n(void)client; (void)id;" > f
      }
      if (!whole && lang == "cpp") {
        print "#include <redu/sandbox.hpp>\n#include <cstdio>\n#include <cstring>\n#include <iostream>\n#include <string>\n#include <vector>" > f
        print "void example(redu::Client &client, const std::string &id);" > f
        print "void example(redu::Client &client, const std::string &id) {\n(void)client; (void)id;" > f
      }
      printf "#line %d \"%s\"\n%s", start, doc, body > f
      if (!whole && lang == "c") print "return NULL;\n}\nint main(void) { return 0; }" > f
      if (!whole && lang == "cpp") print "}\nint main() { return 0; }" > f
      close(f)
    }
    !on && /^```(c|cpp)$/ { lang = substr($0, 4); start = NR + 1; body = ""; on = 1; next }
    on && /^```/          { emit(); on = 0; next }
    on                    { body = body $0 "\n" }
  ' "$root/$doc"
done
fail=0; count=0
for f in "$dir"/*.c "$dir"/*.cpp; do
  [ -f "$f" ] || continue
  count=$((count + 1))
  where=$(grep -m 1 '^#line ' "$f" | sed 's/^#line \([0-9]*\) "\(.*\)"$/\2 line \1/')
  case "$f" in
    *.c)   cc -std=c11 -Wall -Wextra -Werror $extra -I"$root/include" "$f" "$lib" -lcurl -lpthread -lm -o "$f.bin" || { echo "does not build: $where"; fail=1; } ;;
    *.cpp) c++ -std=c++17 -Wall -Wextra -Werror $extra -I"$root/include" "$f" "$lib" -lcurl -lpthread -lm -o "$f.bin" || { echo "does not build: $where"; fail=1; } ;;
  esac
  rm -f "$f.bin"
done
[ "$count" -gt 0 ] || { echo "no examples found"; exit 1; }
[ $fail = 0 ] && echo "examples of README.md and docs/reference.md: $count build"
exit $fail
