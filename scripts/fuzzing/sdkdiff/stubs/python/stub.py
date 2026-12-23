"""Python-SDK leg of the cross-SDK differential: one JSON request on stdin, one
JSON response on stdout. Calls the SDK; never prints the token. The SDK
checkout is named by SDKDIFF_SDKS_DIR."""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.environ.get("SDKDIFF_SDKS_DIR", ""), "python"))
import keyorix  # noqa: E402


def sha(s):
    return hashlib.sha256(str(s).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def classify(err):
    r = {"status": "error", "class": "other", "native": type(err).__name__, "count": 0}
    code = getattr(err, "status_code", None)
    if isinstance(code, int):
        r["http_status"] = code
    if isinstance(err, keyorix.AuthError):
        r["class"] = "auth"
    elif isinstance(err, keyorix.ForbiddenError):
        r["class"] = "forbidden"
    elif isinstance(err, keyorix.SecretAlreadyExistsError):
        r["class"] = "conflict"
    elif isinstance(err, (keyorix.SecretNotFoundError, keyorix.NotFoundError)):
        r["class"] = "not_found"
    elif code in (400, 422):
        r["class"] = "validation"
    return r


def run(q):
    try:
        c = keyorix.Client(q["server"], q["token"], timeout=30)
    except Exception:
        return {"status": "error", "class": "other", "native": "construct", "count": 0}
    op = q["op"]
    try:
        if op == "create_secret":
            s = c.create_secret(q["project"], q["environment"], q["name"], q["value"], description=q.get("description", ""))
            return {"status": "ok", "id": s.id, "count": 0}
        if op == "update_secret":
            s = c.update_secret(q["project"], q["environment"], q["name"], q["value"])
            return {"status": "ok", "id": s.id, "count": 0}
        if op == "get_secret":
            return {"status": "ok", "value_sha": sha(c.get_secret_scoped(q["name"], q["project"], q["environment"])), "count": 0}
        if op == "delete_secret":
            c.delete_secret(q["project"], q["environment"], q["name"])
            return {"status": "ok", "count": 0}
        if op == "list_secrets":
            return {"status": "ok", "count": len(c.list_secrets_scoped(q["project"], q["environment"]))}
        return {"status": "absent", "count": 0}
    except Exception as e:  # SDK errors and anything it leaks
        return classify(e)


def main():
    try:
        q = json.loads(sys.stdin.read())
    except ValueError:
        print(json.dumps({"driver_error": "bad request"}))
        sys.exit(2)
    print(json.dumps(run(q)))


if __name__ == "__main__":
    main()
