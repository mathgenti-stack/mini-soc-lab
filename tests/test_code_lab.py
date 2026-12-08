"""Python and SQL practice (Terminal tab): the runners and the challenges' solutions."""

import pytest

from soc_lab import challenges, code_lab


@pytest.fixture(scope="module")
def challenge_set():
    return challenges.load_challenges()


@pytest.fixture(scope="module")
def python_files(challenge_set):
    return challenge_set.files("python")


@pytest.fixture(scope="module")
def sql_files(challenge_set):
    return challenge_set.files("sql")


def test_every_python_challenge_works(challenge_set, python_files):
    for challenge in challenge_set.for_environment("python"):
        result = code_lab.run_python(challenge.solution, python_files)
        assert not result.error and challenge.check(result.output), (challenge.id, result)


def test_every_sql_challenge_works(challenge_set, sql_files):
    for challenge in challenge_set.for_environment("sql"):
        result = code_lab.run_sql(challenge.solution, sql_files)
        assert not result.error and challenge.check(result.as_text()), (challenge.id, result)


def test_python_shows_print_and_errors_like_python(python_files):
    assert code_lab.run_python("print(2026 - 1989)", python_files).output == "37\n"
    result = code_lab.run_python("x = 1\nprint(y)", python_files)
    assert result.error == "NameError: name 'y' is not defined (linha 2)"
    assert code_lab.run_python("def f(:", python_files).error.startswith("SyntaxError:")
    assert "input()" in code_lab.run_python("nome = input()", python_files).error


def test_python_files_are_read_only_and_only_the_lab_files(python_files):
    assert code_lab.run_python('print(open("logs/linux_auth.log").readline()[:3])', python_files).output == "Oct\n"
    assert code_lab.run_python('open("./logs/proxy.csv").read()', python_files).error == ""
    assert "PermissionError" in code_lab.run_python('open("logs/proxy.csv", "w")', python_files).error
    assert "FileNotFoundError" in code_lab.run_python('open("/etc/passwd")', python_files).error


def test_an_endless_loop_is_stopped(python_files):
    result = code_lab.run_python("while True:\n    pass", python_files, max_steps=10_000)
    assert "parado" in result.error


def test_sql_starts_fresh_each_run(sql_files):
    changed = code_lab.run_sql("UPDATE Menu SET price = 9 WHERE drink = 'Coffee'; SELECT price FROM Menu WHERE drink = 'Coffee';",
                               sql_files)
    assert changed.rows == [(9,)]
    assert code_lab.run_sql("SELECT price FROM Menu WHERE drink = 'Coffee';", sql_files).rows == [(2.5,)]
    deleted = code_lab.run_sql("DELETE FROM Orders;", sql_files)
    assert deleted.message.endswith("18.") and not deleted.columns


def test_sql_errors_and_semicolons_in_text(sql_files):
    assert code_lab.run_sql("SELEC 1", sql_files).error.startswith("Erro:")
    assert code_lab.run_sql("   ", sql_files).error
    assert code_lab.run_sql("SELECT 'a;b' AS x;", sql_files).rows == [("a;b",)]


def test_sql_tables_and_types(sql_files):
    tables = code_lab.tables(sql_files)
    assert tables["Orders"] == ["id", "drink", "price", "time"] and tables["Menu"] == ["drink", "price"]
    assert set(tables) == {"Orders", "Menu", "auth_logs", "proxy"}
    numbers = code_lab.run_sql("SELECT typeof(id), typeof(price), typeof(time) FROM Orders LIMIT 1;", sql_files)
    assert numbers.rows == [("integer", "real", "text")]
