# openapi-ops.awk -- list the operations of server/http/handlers/openapi.yaml, one
# per line: "METHOD PATH public|bearer QUERY", QUERY being the operation's own
# query parameter names joined by commas, or "-" when it has none. No YAML
# library exists on the DAST host, so this reads the layout the file keeps
# (paths at two spaces, methods at four, an operation's own `security:` and
# `parameters:` at six, parameter items below it, either inline
# `- {name: x, in: query, ...}` or block `- name: x` with `in: query` under it).
# An operation is public when its own
# `security:` is the empty list, or when it has none (or a null one) and the
# file declares no top-level requirement; everything else is bearer.
#
# The layout assumption is checked, not trusted: TestOpenAPIOpsAwkMatchesYAMLParse
# (scripts/dast/nuclei) parses the same file with a real YAML parser and fails
# when this script's list differs from it in any line.
#
# Usage: awk -f openapi-ops.awk openapi.yaml

function flush() {
    if (method == "") return
    sec = op_sec
    if (sec == "unset") sec = top_sec
    param_flush()
    # Path-level parameters apply to every operation under the path unless the
    # operation redeclares the name.
    np = split(path_query, pq, ",")
    for (k = 1; k <= np; k++) if (("," query ",") !~ ("," pq[k] ",")) query = (query == "" ? pq[k] : query "," pq[k])
    print toupper(method), path, (sec == "public" ? "public" : "bearer"), (query == "" ? "-" : query)
    method = ""
}

# param_flush: a block-form parameter item is complete; keep its name if it was
# declared `in: query`.
function param_flush() {
    if (p_name != "" && p_in == "query") add_query(p_name)
    p_name = ""; p_in = ""
}

# add_query NAME: record a query parameter for the operation, or for the path
# while the path-level `parameters:` block is being read.
function add_query(n) {
    if (method == "") path_query = (path_query == "" ? n : path_query "," n)
    else query = (query == "" ? n : query "," n)
}

# value_of_security <rest of the line after "security:">: "public" for [], "bearer"
# for a non-empty inline list, "block" when the list follows on the next lines.
function value_of_security(rest) {
    gsub(/[ \t]/, "", rest)
    if (rest == "[]") return "public"
    if (rest == "") return "block"
    return "bearer"
}

BEGIN { top_sec = "public"; in_paths = 0; method = ""; pending = "" }

# A `security:` with nothing after it is a block list when items follow, and
# null otherwise: null at the top means no requirement, on an operation it
# means the top-level requirement applies.
pending != "" {
    if ($0 ~ /^[ ]*-/) { if (pending == "top") top_sec = "bearer"; else op_sec = "bearer" }
    else { if (pending == "top") top_sec = "public"; else op_sec = "unset" }
    pending = ""
}

/^[^ #]/ {
    flush()
    in_paths = ($0 ~ /^paths:[ ]*$/)
    if ($0 ~ /^security:/) {
        rest = $0; sub(/^security:/, "", rest)
        v = value_of_security(rest)
        if (v == "block") pending = "top"; else top_sec = v
    }
    next
}

!in_paths { next }

/^  \/[^ ]*:[ ]*$/ {
    flush()
    path = $0; sub(/^  /, "", path); sub(/:[ ]*$/, "", path)
    path_query = ""; in_params = 0
    next
}

/^    parameters:/ { flush(); in_params = 1; p_ind = -1; p_name = ""; p_in = ""; next }

/^    (get|put|post|delete|options|head|patch|trace):/ {
    flush()
    if (in_params) param_flush()
    method = $0; sub(/^    /, "", method); sub(/:.*$/, "", method)
    op_sec = "unset"; query = ""; in_params = 0; p_name = ""; p_in = ""
    next
}

/^      [a-zA-Z]/ { if (method != "") { param_flush(); in_params = ($0 ~ /^      parameters:/); p_ind = -1 } }

# Parameter items sit at one indentation, taken from the first item (the file
# uses eight spaces almost everywhere, seven in a few places); a `- ` deeper than
# that belongs to a nested list such as an enum and is not a parameter.
in_params && /^ +- / {
    ind = match($0, /[^ ]/) - 1
    if (p_ind < 0) p_ind = ind
    if (ind != p_ind) next
    param_flush()
    item = $0; sub(/^ +- */, "", item)
    if (item ~ /^\{/) {
        n = item; i = item
        if (match(n, /name: *[^,} ]+/)) { n = substr(n, RSTART, RLENGTH); sub(/name: */, "", n) } else n = ""
        if (match(i, /in: *[^,} ]+/)) { i = substr(i, RSTART, RLENGTH); sub(/in: */, "", i) } else i = ""
        if (n != "" && i == "query") add_query(n)
    } else if (item ~ /^name:/) {
        p_name = item; sub(/^name: */, "", p_name); sub(/ .*$/, "", p_name)
    }
    next
}

in_params && /^ +in: *query *$/ { if (match($0, /[^ ]/) - 1 == p_ind + 2) p_in = "query"; next }

/^      security:/ {
    if (method == "") next
    rest = $0; sub(/^      security:/, "", rest)
    v = value_of_security(rest)
    if (v == "block") pending = "op"; else op_sec = v
    next
}

END { flush() }
