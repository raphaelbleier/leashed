#!/usr/bin/env python3
"""The one shell-command reader every hook shares.

parse(text) returns every command the text would start, after unwrapping
operators, loops, substitutions, wrappers (sudo, timeout, xargs, ...), shells
(`bash -c`, heredocs) and `docker exec|run`. It reads shell syntax well enough
for a guard; it is not a shell. A script file's content is never opened.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

TOOLBOX = "bb-toolbox"
SHELLS = {"bash", "sh", "zsh", "dash", "ash", "ksh"}
INTERPRETERS = {"python", "python3", "node", "deno", "bun", "perl", "ruby"}
# programs whose job is to talk to the network, and everything that can
CLIENTS = {"curl", "wget", "http", "https", "httpie", "xh", "nc", "ncat", "netcat", "nmap",
           "masscan", "ffuf", "nuclei", "httpx", "katana", "sqlmap", "dalfox", "gobuster",
           "feroxbuster", "openssl", "ssh", "telnet", "ws", "websocat", "grpcurl", "hey", "ab",
           "wrk", "socat", "dig", "host", "ping"}
# git is here and not in CLIENTS: only its network subcommands keep the name (see _unwrap)
NET = CLIENTS | INTERPRETERS | {"chromium", "google-chrome", "firefox", "git"}
GIT_NET = {"clone", "fetch", "pull", "push", "ls-remote", "submodule"}
GIT_GLOBAL = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
USER_FLAGS = {"-u", "--user", "--privileged"}
KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "}", "coproc"}
LOOKUPS = {"which", "type", "whereis", "hash", "man"}
# wrapper -> its options that take a separate value
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"}, "doas": {"-u"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"}, "nice": {"-n"},
    "ionice": {"-c", "-n"}, "env": {"-u", "--unset", "-C", "--chdir"},
    "nohup": set(), "setsid": set(), "exec": set(), "command": set(), "builtin": set(),
    "time": set(), "stdbuf": {"-i", "-o", "-e"}, "flock": {"-w", "-E"},
    "proxychains": {"-f"}, "proxychains4": {"-f"}, "strace": {"-o", "-e", "-p", "-s"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-a", "-E", "-s"},
    "parallel": {"-j", "-n", "-I", "-a"},
    "nsenter": {"-t", "--target", "-S", "--setuid", "-G", "--setgid"},
    "unshare": {"-S", "--setuid", "-G", "--setgid", "-R", "--root", "-w", "--wd", "--propagation",
                "--map-user", "--map-group", "--setgroups"},
    "systemd-run": {"-u", "--unit", "--description", "--slice", "-p", "--property", "-E", "--setenv",
                    "--uid", "--gid", "--working-directory", "-M", "--machine", "-H", "--host",
                    "--nice", "--service-type"},
    "busybox": set(),
}
ASSIGN = re.compile(r"^[A-Za-z_]\w*\+?=")
OPERATORS = ";&|()\n"


class Cmd:
    def __init__(self, argv, box=None, body="", dynamic=False, docker=None):
        self.argv = argv          # words, quotes removed
        self.box = box            # container it runs in; "" for a new one; None on the host
        self.body = body          # heredoc or here-string fed to it
        self.dynamic = dynamic    # arguments arrive at run time (variables, xargs)
        self.docker = docker      # (subcommand, {flag: value}) for docker itself
        self.name = Path(argv[0]).name if argv else ""


def read_event(hook):
    """(tool name, tool input) of the hook event on stdin, or None when it is unreadable.

    All three hooks fail open here: without an event there is no command to judge, and the
    agent host never sends such input. The caller exits 0; the stderr line keeps it visible.
    """
    try:
        event = json.load(sys.stdin)
    except (ValueError, RecursionError):
        event = None
    tool_input = event.get("tool_input", {}) if isinstance(event, dict) else None
    if not isinstance(tool_input, dict):
        print(f"LEASHED {hook}: unreadable hook event, nothing checked", file=sys.stderr)
        return None
    return event.get("tool_name", ""), tool_input


def _balanced(text, i):
    """Index of the ')' closing the '(' before text[i]."""
    depth, quote = 1, ""
    while i < len(text):
        c = text[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(text)


def _split(text):
    """([words, fed-in text, piped on] per command, inner texts of substitutions)."""
    segments, subs, heredocs = [], [], []
    words, word, redirect, quoted = [], None, None, False
    body = []
    i, n = 0, len(text)

    def end_word():
        nonlocal word, redirect, quoted
        if word is None:
            return
        if redirect == "<<":
            heredocs.append((word, body, quoted))
        elif redirect == "<<<":
            body.append(word)
        elif redirect is None:
            words.append(word)
        word, redirect, quoted = None, None, False

    def end_segment(piped=False):
        nonlocal words, body
        end_word()
        if words:
            segments.append((words, body, piped))
            words, body = [], []

    def substitution(i):
        """Consume `...` or $(...) at i; returns the index after it, or None."""
        if text[i] == "`":
            end = text.find("`", i + 1)
            end = n if end < 0 else end
            subs.append(text[i + 1:end])
            return end + 1
        if text.startswith("$(", i):
            end = _balanced(text, i + 2)
            subs.append(text[i + 2:end])
            return end + 1
        return None

    while i < n:
        c = text[i]
        after = substitution(i)
        if after is not None:
            word = (word or "") + "$_"
            i = after
        elif c == "\\":
            quoted = True
            if i + 1 < n and text[i + 1] != "\n":
                word = (word or "") + text[i + 1]
            i += 2
        elif c == "'":
            quoted = True
            end = text.find("'", i + 1)
            end = n if end < 0 else end
            word = (word or "") + text[i + 1:end]
            i = end + 1
        elif c == '"':
            word, quoted = word or "", True
            i += 1
            while i < n and text[i] != '"':
                after = substitution(i)
                if after is not None:
                    word += "$_"
                    i = after
                elif text[i] == "\\" and i + 1 < n and text[i + 1] in '$`"\\\n':
                    word += text[i + 1].strip("\n")
                    i += 2
                else:
                    word += text[i]
                    i += 1
            i += 1
        elif c == "#" and word is None:
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif c in " \t\r":
            end_word()
            i += 1
        elif c in "<>" or text.startswith("&>", i):
            if text.startswith(("<(", ">("), i):
                end = _balanced(text, i + 2)
                subs.append(text[i + 2:end])
                i = end + 1
                continue
            if word is not None and word.isdigit():
                word = None
            end_word()
            op = re.compile(r"<<<|<<-?|>>|>&|<&|>\||&>>?|<>|[<>]").match(text, i).group(0)
            redirect = "<<" if op in ("<<", "<<-") else op
            i += len(op)
        elif c in OPERATORS:
            end_segment(c == "|" and text[i + 1:i + 2] != "|" and text[i - 1:i] != "|")
            i += 1
            if c == "\n":
                for delimiter, sink, literal in heredocs:
                    lines = []
                    while i < n:
                        end = text.find("\n", i)
                        end = n if end < 0 else end
                        line, i = text[i:end], end + 1
                        if line.strip() == delimiter:
                            break
                        lines.append(line)
                    sink.append("\n".join(lines))
                    if not literal:  # the shell runs substitutions in the body
                        subs.extend(a or b for a, b in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", sink[-1]))
                heredocs.clear()
        else:
            word = (word or "") + c
            i += 1
    end_segment()
    return [(w, "\n".join(b), piped) for w, b, piped in segments], subs


def parse(text, box=None, depth=0) -> list:
    if depth > 8:
        return []
    segments, subs = _split(str(text))
    out, feed = [], ""
    for words, body, piped in segments:
        out += _unwrap(words, box, body, False, depth, feed)
        feed = _piped_text(words, body) if piped else ""
    for sub in subs:
        out += parse(sub, box, depth + 1)
    return out


def _piped_text(words, body):
    """What `echo`, `printf` or a heredoc'd `cat` sends down a pipe, "" when that cannot be told."""
    name = Path(words[0]).name
    if name in ("echo", "printf"):
        at, _ = _options(words, 1, set())
        return " ".join(words[at:]).replace("\\n", "\n")
    return body if name == "cat" else ""


def _options(words, i, valued):
    """Skip options from i; returns (index of the first operand, {flag: value})."""
    flags = {}
    while i < len(words) and words[i].startswith("-") and words[i] != "-":
        tok = words[i]
        i += 1
        if tok == "--":
            break
        if tok.startswith("--"):
            name, eq, value = tok.partition("=")
            if not eq and name in valued:
                value, i = "".join(words[i:i + 1]), i + 1
            flags[name] = value
            continue
        for at, letter in enumerate(tok[1:], 1):  # -itu root, -u0
            name, value = "-" + letter, ""
            if name in valued:
                value = tok[at + 1:]
                if not value:
                    value, i = "".join(words[i:i + 1]), i + 1
                flags[name] = value
                break
            flags[name] = value
    return i, flags


def _unwrap(words, box, body, dynamic, depth, feed=""):
    i = 0
    while i < len(words) and (words[i] in KEYWORDS or words[i] == "function" or ASSIGN.match(words[i])):
        i += 2 if words[i] == "function" else 1  # `function name`
    words = words[i:]
    if not words:
        return []
    name, rest = Path(words[0]).name, words[1:]
    if name in LOOKUPS or (name == "command" and rest[:1] in (["-v"], ["-V"])):
        return []
    dynamic = dynamic or any("$" in w for w in words)

    def again(inner, inner_box=box, fed=body, dyn=dynamic):
        return _unwrap(inner, inner_box, fed, dyn, depth, feed)

    def shell(script):
        cmds = parse(script, box, depth + 1)
        for cmd in cmds:
            cmd.dynamic = cmd.dynamic or dynamic
        return cmds

    if name in WRAPPERS:
        at, flags = _options(words, 1, WRAPPERS[name])
        if name == "env" and "-S" in flags:
            return shell(" ".join([flags["-S"], *words[at:]]))
        if name in ("timeout", "flock"):
            at += 1  # the duration, the lock file
        if words[at:at + 1] == ["-c"]:
            return shell(" ".join(words[at + 1:at + 2]))
        return again(words[at:], dyn=dynamic or name in ("xargs", "parallel"))
    if name == "eval":
        return shell(" ".join(rest))
    if name in ("su", "watch"):
        if name == "watch":
            at, _ = _options(words, 1, {"-n", "--interval"})
            return shell(" ".join(words[at:]))
        _, flags = _options(words, 1, {"-c", "-s", "-g"})
        return shell(flags.get("-c", "")) + [Cmd(words, box, body, dynamic)]
    if name in SHELLS:
        at, command_string = 0, False
        while at < len(rest) and rest[at].startswith(("-", "+")) and rest[at] not in ("-", "--"):
            tok = rest[at]
            at += 1
            if tok.startswith("--"):
                at += tok in ("--rcfile", "--init-file")
            else:
                command_string |= "c" in tok
                at += tok.count("o") + tok.count("O")  # -o pipefail
        stdin = "-s" in rest[:at] or rest[at:] in ([], ["-"], ["--"])
        if rest[at:at + 1] in (["-"], ["--"]):
            at += 1
        if command_string:
            return shell(" ".join(rest[at:at + 1]))
        if stdin and (body or feed):
            return shell(body or feed)
    if name in INTERPRETERS and all(t.startswith("-") for t in rest):
        body = body or feed
    if name == "script":
        for at, tok in enumerate(rest):
            if tok.startswith("--command="):
                return shell(tok.partition("=")[2])
            if tok == "--command" or (tok[:1] == "-" and tok[:2] != "--" and tok.endswith("c")):
                return shell(" ".join(rest[at + 1:at + 2]))
    if name == "git":
        at, _ = _options(words, 1, GIT_GLOBAL)
        cmd = Cmd(words, box, body, dynamic)
        if not GIT_NET & set(words[at:at + 1]):
            cmd.name = ""  # nothing leaves the machine
        return [cmd]
    if name.startswith("$") and (rest[:1] == ["exec"] or rest[:2] == ["container", "exec"]):
        cmds = _docker(["docker", *rest], box, body, dynamic, depth, feed)  # D=docker; $D exec
        at, flags = _options(rest, rest.index("exec") + 1, EXEC_VALUED)
        if USER_FLAGS & flags.keys() or rest[at:at + 1] == [TOOLBOX]:
            return cmds
    if name == "find":
        out = [Cmd(words, box, body, dynamic)]
        for at, tok in enumerate(words):
            if tok in ("-exec", "-execdir", "-ok"):
                inner = []
                for t in words[at + 1:]:
                    if t in (";", "+"):
                        break
                    inner.append(t)
                out += again(inner, dyn=True)
        return out
    if name in ("docker", "podman", "nerdctl", "docker-compose"):
        return _docker(words, box, body, dynamic, depth, feed)
    return [Cmd(words, box, body, dynamic)]


DOCKER_GLOBAL = {"-H", "--host", "--context", "-c", "-l", "--log-level", "--config"}
COMPOSE_GLOBAL = {"-f", "--file", "-p", "--project-name", "--profile", "--env-file",
                  "--project-directory"}
EXEC_VALUED = {"-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file", "--detach-keys"}
RUN_VALUED = EXEC_VALUED | {
    "-v", "--volume", "-p", "--publish", "-h", "--hostname", "-m", "--memory", "-c", "-l",
    "--label", "-a", "--attach", "--name", "--network", "--net", "--entrypoint", "--mount",
    "--platform", "--cpus", "--cap-add", "--cap-drop", "--security-opt", "--device", "--add-host",
    "--dns", "--pid", "--ipc", "--userns", "--group-add", "--tmpfs", "--pull", "--restart",
    "--shm-size", "--ulimit", "--gpus"}


def _docker(words, box, body, dynamic, depth, feed=""):
    name = Path(words[0]).name
    compose = name == "docker-compose"
    at, _ = _options(words, 1, COMPOSE_GLOBAL if compose else DOCKER_GLOBAL)
    if words[at:at + 1] == ["compose"]:
        compose = True
        at, _ = _options(words, at + 1, COMPOSE_GLOBAL)
    elif words[at:at + 1] == ["container"]:
        at += 1
    sub = "".join(words[at:at + 1])
    if sub not in ("exec", "run", "create"):
        return [Cmd(words, box, body, dynamic)]
    at, flags = _options(words, at + 1, EXEC_VALUED if sub == "exec" else RUN_VALUED)
    target, inner = "".join(words[at:at + 1]), words[at + 1:]
    if "--entrypoint" in flags:
        inner = [flags["--entrypoint"], *inner]
    out = [Cmd(words, box, body, dynamic, docker=(sub, flags))]
    # a compose service name or a new container is never the toolbox itself
    inside = "" if sub != "exec" else (f"compose:{target}" if compose else target)
    return out + _unwrap(inner, inside, body, dynamic, depth + 1, feed)
