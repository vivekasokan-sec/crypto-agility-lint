"""The lexer blanks comments without shifting later columns."""

from crypto_agility_lint.lex import lex_source


def test_mask_keeps_the_source_length() -> None:
    source = (
        'sum := sha256.Sum256(data) // "sha256" is not a second hit\n'
        "raw := `CREATE TABLE t (algorithm VARCHAR(32))`\n"
    )
    lexed = lex_source(source, "go")
    assert len(lexed.code) == len(source)
    comment = lexed.code.split("\n", 1)[0]
    assert '"' not in comment
    assert "sha256.Sum256" in comment
    assert any("CREATE TABLE" in item.value for item in lexed.strings)
