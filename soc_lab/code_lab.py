"""Python and SQL practice for the Terminal tab: run a learner's code against the lab's files.

The challenges for the "python" and "sql" environments live in data/terminal/challenges.json like the
shell ones. Here is only the part that runs the code:

- run_python: real Python (the same interpreter as the dashboard; in the browser build, Pyodide). The lab
  files can be opened read-only by their terminal names (logs/linux_auth.log...), print() is shown, and a
  program that runs too long is stopped, so an endless loop does not freeze the page.
- run_sql: SQLite in memory, a fresh database on every run, with one table per CSV file of the "sql"
  environment (the café's Orders and Menu, the lab's auth_logs and proxy). Anything may be changed:
  the next run starts from the original data again.

This is a practice box for the person using it, on their own computer or in their own browser; it is not a
sandbox for untrusted code.
"""

from __future__ import annotations

import builtins
import contextlib
import csv
import io
import posixpath
import sys
import traceback
from dataclasses import dataclass, field
from pathlib import Path

MAX_OUTPUT = 20_000  # characters of print() output kept
MAX_STEPS = 3_000_000  # executed lines before a program is stopped (an endless loop)
MAX_ROWS = 500  # result rows shown
CODE_NAME = "<seu código>"


@dataclass
class PythonResult:
    output: str = ""
    error: str = ""


@dataclass
class SqlResult:
    columns: list[str] = field(default_factory=list)
    rows: list[tuple] = field(default_factory=list)
    message: str = ""
    error: str = ""
    truncated: bool = False

    def as_text(self) -> str:
        """The result as plain text, one row per line and columns separated by |, like the sqlite3 shell."""
        if self.error:
            return self.error
        lines = ["|".join("" if v is None else str(v) for v in row) for row in self.rows]
        return "\n".join(lines) + ("\n" if lines else "")


class TooLong(Exception):
    pass


# --------------------------------------------------------------------------------------------------- Python
def _lab_open(files: dict[str, Path]):
    def lab_open(name, mode="r", *args, encoding=None, **kwargs):
        if any(ch in str(mode) for ch in "wax+"):
            raise PermissionError("Os arquivos do lab são só para leitura (aqui não dá para escrever).")
        key = posixpath.normpath(str(name).replace("\\", "/").removeprefix("~/").removeprefix("./"))
        if key not in files:
            raise FileNotFoundError(f"[Errno 2] No such file or directory: '{name}'")
        if "b" not in str(mode) and encoding is None:
            encoding = "utf-8"
        return builtins.open(files[key], mode, *args, encoding=encoding, **kwargs)
    return lab_open


def _no_input(*_args, **_kwargs):
    raise RuntimeError("input() não funciona aqui: coloque o valor direto numa variável, por exemplo nome = \"Ana\".")


def run_python(code: str, files: dict[str, Path], max_steps: int = MAX_STEPS) -> PythonResult:
    """Run code with the lab files available by their terminal names; never raises."""
    try:
        compiled = compile(code, CODE_NAME, "exec")
    except SyntaxError as exc:
        return PythonResult(error=f"{type(exc).__name__}: {exc.msg} (linha {exc.lineno})")
    out = io.StringIO()
    namespace = {"__name__": "__main__", "open": _lab_open(files), "input": _no_input}
    steps = 0

    def tracer(frame, event, arg):
        nonlocal steps
        if event == "line":
            steps += 1
            if steps > max_steps:
                raise TooLong
        return tracer

    error = ""
    previous = sys.gettrace()
    try:
        with contextlib.redirect_stdout(out):
            sys.settrace(tracer)
            try:
                exec(compiled, namespace)
            finally:
                sys.settrace(previous)
    except TooLong:
        error = "O programa foi parado: rodou tempo demais (um loop que nunca termina?)."
    except SystemExit:
        pass
    except BaseException as exc:  # the learner's error, shown like Python shows it
        line = next((f.lineno for f in reversed(traceback.extract_tb(exc.__traceback__)) if f.filename == CODE_NAME), None)
        error = f"{type(exc).__name__}: {exc}" + (f" (linha {line})" if line else "")
    text = out.getvalue()
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + "\n... (saída cortada)\n"
    return PythonResult(text, error)


# ------------------------------------------------------------------------------------------------------ SQL
def _column_type(values: list[str]) -> str:
    present = [v for v in values if v != ""]
    if present and all(v.lstrip("-").isdigit() for v in present):
        return "INTEGER"
    try:
        if present:
            [float(v) for v in present]
            return "REAL"
    except ValueError:
        pass
    return "TEXT"


def _convert(value: str, kind: str):
    if value == "":
        return None
    return int(value) if kind == "INTEGER" else float(value) if kind == "REAL" else value


def _load(connection, name: str, path: Path) -> None:
    with open(path, encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    header, data = rows[0], rows[1:]
    kinds = [_column_type([row[i] for row in data]) for i in range(len(header))]
    columns = ", ".join(f'"{col}" {kind}' for col, kind in zip(header, kinds))
    connection.execute(f'CREATE TABLE "{name}" ({columns})')
    marks = ", ".join("?" for _ in header)
    connection.executemany(f'INSERT INTO "{name}" VALUES ({marks})',
                           [[_convert(v, k) for v, k in zip(row, kinds)] for row in data])


def table_name(path_in_lab: str) -> str:
    """tables/Orders.csv -> Orders"""
    return posixpath.splitext(posixpath.basename(path_in_lab))[0]


def statements(sql: str) -> list[str]:
    import sqlite3

    result, current = [], ""
    for char in sql:
        current += char
        if char == ";" and sqlite3.complete_statement(current):  # a ; inside quotes does not end it
            result.append(current.strip())
            current = ""
    if current.strip():
        result.append(current.strip())
    return [s for s in result if s.strip().strip(";").strip()]


def run_sql(sql: str, files: dict[str, Path]) -> SqlResult:
    """Run one or more statements on a fresh in-memory database; the last SELECT is the result."""
    try:
        import sqlite3
    except ImportError:
        return SqlResult(error="O SQLite não carregou neste navegador. Recarregue a página e tente de novo.")
    connection = sqlite3.connect(":memory:")
    try:
        for path_in_lab, source in files.items():
            _load(connection, table_name(path_in_lab), source)
        parts = statements(sql)
        if not parts:
            return SqlResult(error="Escreva uma consulta, por exemplo: SELECT * FROM Orders;")
        result = SqlResult()
        for part in parts:
            try:
                cursor = connection.execute(part)
            except sqlite3.Error as exc:
                return SqlResult(error=f"Erro: {exc}")
            if cursor.description:
                result = SqlResult(columns=[d[0] for d in cursor.description])
                rows = cursor.fetchmany(MAX_ROWS + 1)
                result.truncated = len(rows) > MAX_ROWS
                result.rows = rows[:MAX_ROWS]
            else:
                changed = cursor.rowcount if cursor.rowcount >= 0 else 0
                result = SqlResult(message=f"Comando executado. Linhas alteradas: {changed}.")
        return result
    finally:
        connection.close()


def tables(files: dict[str, Path]) -> dict[str, list[str]]:
    """Table name -> column names, for the list shown next to the editor."""
    out = {}
    for path_in_lab, source in files.items():
        with open(source, encoding="utf-8", newline="") as handle:
            out[table_name(path_in_lab)] = next(csv.reader(handle))
    return out
