"""Comment and string splitter for Java, Go, and JavaScript/TypeScript.

The masks keep the same length as the source so columns stay stable.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class StringLit:
    value: str
    start: int
    end: int
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class Comment:
    text: str
    line: int


@dataclass(frozen=True, slots=True)
class Lexed:
    code: str
    strings: tuple[StringLit, ...]
    comments: tuple[Comment, ...]


def line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    previous = text.rfind("\n", 0, index)
    return line, index - previous


def lex_source(text: str, language: str) -> Lexed:
    slash_comments = language in {"java", "go", "javascript", "typescript"}
    block_comments = slash_comments
    hash_comments = language in {"yaml", "ini"}
    backticks = language in {"go", "javascript", "typescript"}
    chars: list[str] = []
    strings: list[StringLit] = []
    comments: list[Comment] = []
    i = 0
    n = len(text)
    line = 1

    def mark_comment(start_line: int, raw: str) -> None:
        comments.append(Comment(raw, start_line))

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if slash_comments and ch == "/" and nxt == "/":
            start_line = line
            raw = []
            while i < n and text[i] != "\n":
                raw.append(text[i])
                chars.append(" ")
                i += 1
            mark_comment(start_line, "".join(raw))
            continue
        if block_comments and ch == "/" and nxt == "*":
            start_line = line
            raw = ["/", "*"]
            chars.append(" ")
            chars.append(" ")
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                raw.append(text[i])
                if text[i] == "\n":
                    line += 1
                    chars.append("\n")
                else:
                    chars.append(" ")
                i += 1
            if i < n:
                raw.append("*")
                raw.append("/")
                chars.append(" ")
                chars.append(" ")
                i += 2
            mark_comment(start_line, "".join(raw))
            continue
        if hash_comments and ch == "#":
            start_line = line
            raw = []
            while i < n and text[i] != "\n":
                raw.append(text[i])
                chars.append(" ")
                i += 1
            mark_comment(start_line, "".join(raw))
            continue
        if ch in {'"', "'"} or (backticks and ch == "`"):
            quote = ch
            start = i
            start_line, start_col = line, line_col(text, i)[1]
            i += 1
            body: list[str] = []
            while i < n:
                if text[i] == "\\" and quote != "`":
                    body.append(text[i])
                    i += 1
                    if i < n:
                        body.append(text[i])
                        if text[i] == "\n":
                            line += 1
                        i += 1
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n" and quote != "`":
                    body.append(text[i])
                    line += 1
                    i += 1
                    break
                body.append(text[i])
                if text[i] == "\n":
                    line += 1
                i += 1
            value = "".join(body)
            strings.append(StringLit(value, start, i, start_line, start_col))
            for char in text[start:i]:
                chars.append("\n" if char == "\n" else " ")
            continue
        chars.append(ch)
        if ch == "\n":
            line += 1
        i += 1
    return Lexed("".join(chars), tuple(strings), tuple(comments))
