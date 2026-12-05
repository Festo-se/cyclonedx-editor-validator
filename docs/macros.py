# SPDX-License-Identifier: GPL-3.0-or-later
"""
Zensical macros which generate the command-line reference from cdx-ev's argparse parser.

This keeps argparse as the single source of truth for usage, descriptions and options.
The module is loaded through the ``macros`` Markdown extension
configured in ``zensical.toml`` and its macros are available in every page that sets
``render_macros: true`` in its front matter:

    {{ cli("set") }}                        reference for ``cdx-ev set``
    {{ cli("vex list") }}                   nested subcommands are addressed by their path
    {{ cli("", commands_link="{}.md") }}    global options and a linked list of all commands
    {{ amend_operations() }}                overview table of all amend operations
    {{ amend_operation("add-bom-ref") }}    full documentation of a single amend operation

Linked lists (subcommands with ``commands_link`` and the amend operations table) fail the build if
a listed item isn't documented on the page its link points to or that page is missing in the nav.
"""

import argparse
import html
import inspect
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from cdxev.__main__ import create_parser, get_operation_details
from cdxev.amend.command import get_all_operations

if TYPE_CHECKING:
    from zensical.extensions.macros import MacroEnv

USAGE_WIDTH = 90
"""Fixed line width for usage strings, so the output doesn't depend on the terminal size."""

_INLINE_LITERAL = re.compile(r"``(.+?)``", re.DOTALL)
_CODE_SPAN = re.compile(r"`[^`]+`")


def _to_markdown(text: str) -> str:
    """Converts reST inline literals to Markdown and escapes HTML outside code spans."""
    text = _INLINE_LITERAL.sub(r"`\1`", text)
    result = []
    pos = 0
    for match in _CODE_SPAN.finditer(text):
        result.append(html.escape(text[pos : match.start()], quote=False))
        result.append(match.group(0))
        pos = match.end()
    result.append(html.escape(text[pos:], quote=False))
    return "".join(result)


def _table_cell(text: str) -> str:
    return " ".join(_to_markdown(text).split()).replace("|", "\\|")


def _table(header: tuple[str, str], rows: list[tuple[str, str]]) -> list[str]:
    lines = [f"| {header[0]} | {header[1]} |", "| --- | --- |"]
    lines += [f"| {left} | {right} |" for left, right in rows]
    return lines + [""]


def _find_parser(path: str) -> argparse.ArgumentParser:
    parser: argparse.ArgumentParser = create_parser()
    for name in path.split():
        subparser = next(
            (
                action.choices[name]
                for action in parser._actions
                if isinstance(action, argparse._SubParsersAction) and name in action.choices
            ),
            None,
        )
        if not isinstance(subparser, argparse.ArgumentParser):
            raise ValueError(f"'{path}' is not a command of cdx-ev")
        parser = subparser
    return parser


def _usage(parser: argparse.ArgumentParser) -> str:
    # The formatter classes used by cdx-ev only differ in how they format descriptions, not usage.
    formatter = argparse.HelpFormatter(prog=parser.prog, width=USAGE_WIDTH)
    formatter.add_usage(parser.usage, parser._actions, parser._mutually_exclusive_groups)
    return formatter.format_help().strip()


def _invocation(parser: argparse.ArgumentParser, action: argparse.Action) -> str:
    formatter = parser._get_formatter()
    if not action.option_strings:
        return str(action.metavar or action.dest)
    names = ", ".join(action.option_strings)
    if action.nargs == 0:
        return names
    return f"{names} {formatter._format_args(action, action.dest.upper())}"


def _action_description(parser: argparse.ArgumentParser, action: argparse.Action) -> str:
    text = parser._get_formatter()._expand_help(action) if action.help else ""
    parts = [_table_cell(text)] if text else []
    if action.required and action.option_strings:
        parts.append("**Required.**")
    if action.choices:
        parts.append("Choices: " + ", ".join(f"`{c}`" for c in action.choices) + ".")
    if action.nargs != 0 and action.default not in (None, "", argparse.SUPPRESS):
        parts.append(f"Default: `{action.default}`.")
    return " ".join(parts)


def _render_commands(
    choices_actions: list[argparse.Action], commands_link: Optional[str]
) -> list[str]:
    rows = []
    for choice in choices_actions:
        name = f"`{choice.dest}`"
        if commands_link:
            name = f"[{name}]({commands_link.format(choice.dest)})"
        rows.append((name, _table_cell(choice.help or "")))
    return _table(("Command", "Description"), rows)


def _macro_arguments(page_file: Path, macro: str) -> set[str]:
    """Returns the first string argument of every call of *macro* in a Markdown file."""
    if not page_file.is_file():
        return set()
    text = page_file.read_text(encoding="utf-8")
    return set(re.findall(rf"\b{macro}\(\s*[\"']([^\"']*)[\"']", text))


@dataclass
class _Page:
    """The page a macro is rendered on, used to check that listed items are documented."""

    file: Path
    docs_dir: Path
    nav: set[str]
    """Paths of all pages in the navigation, relative to *docs_dir*."""


def _check_documented(
    items: dict[str, str], macro: str, link: Optional[str], page: Optional[_Page]
) -> None:
    """
    Ensures every listed item is documented on the page its link points to.

    This turns forgotten documentation into a build error, e.g. when a new command, subcommand or
    amend operation is added without a corresponding page or section, or when a new page is
    missing from the navigation.

    :param items: Maps item names, as inserted into *link*, to the argument of the *macro* call
                  that documents the item.
    :param macro: Name of the macro that documents a single item.
    :param link: Format string of the item links, e.g. ``"{}.md"`` or ``"#{}"``.
    :param page: The page the list of items is rendered on.
    """
    if not link or page is None:
        return
    missing = []
    for name, argument in items.items():
        target = link.format(name).split("#")[0]
        doc_file = (page.file.parent / target).resolve() if target else page.file
        doc_path = doc_file.relative_to(page.docs_dir).as_posix()
        if argument not in _macro_arguments(doc_file, macro):
            missing.append(f'{macro}("{argument}") to {doc_path}')
        if doc_path not in page.nav:
            missing.append(f"{doc_path} to the nav in zensical.toml")
    if missing:
        raise ValueError(f"Undocumented items, add: {'; '.join(missing)}")


def cli(
    path: str,
    description: bool = True,
    commands_link: Optional[str] = None,
    page: Optional[_Page] = None,
) -> str:
    """
    Renders the reference documentation of a (sub)command.

    :param path: Space-separated command path below ``cdx-ev``, e.g. ``"vex list"``.
                 An empty string renders the top-level parser.
    :param description: Whether to include the parser's description.
    :param commands_link: Format string to turn subcommand names into links, e.g. ``"{}.md"``
                          or ``"#{}"``. ``{}`` is replaced with the subcommand name.
                          Every linked subcommand must be documented with ``cli`` on the
                          target page.
    :param page: The page this reference is rendered on.
    """
    parser = _find_parser(path)
    lines: list[str] = []

    if description and parser.description:
        if parser.formatter_class is argparse.RawDescriptionHelpFormatter:
            lines += ["```text", parser.description.rstrip(), "```", ""]
        else:
            lines += [_to_markdown(parser.description), ""]

    lines += ["```text", _usage(parser), "```", ""]

    for group in parser._action_groups:
        actions = [a for a in group._group_actions if a.help is not argparse.SUPPRESS]
        if not actions:
            continue
        title = group.title or ""
        if title == "positional arguments" and all(
            isinstance(a, argparse._SubParsersAction) for a in actions
        ):
            title = "subcommands"
        lines += [f"**{title[:1].upper() + title[1:]}**", ""]
        if group.description:
            lines += [_to_markdown(group.description), ""]

        rows = []
        for action in actions:
            if isinstance(action, argparse._SubParsersAction):
                subcommands = {name: f"{path} {name}".strip() for name in action.choices}
                _check_documented(subcommands, "cli", commands_link, page)
                lines += _render_commands(action._choices_actions, commands_link)
            else:
                rows.append(
                    (f"`{_invocation(parser, action)}`", _action_description(parser, action))
                )
        if rows:
            lines += _table(("Argument", "Description"), rows)

    return "\n".join(lines)


def _operations() -> dict[str, Any]:
    details = (get_operation_details(op) for op in get_all_operations())
    return {d.name: d for d in sorted(details, key=lambda d: d.name)}


def amend_operations(link: str = "#{}", page: Optional[_Page] = None) -> str:
    """
    Renders a table of all amend operations with their summary.

    :param link: Format string to turn operation names into links. ``{}`` is replaced with the
                 operation name. Pass an empty string to disable links. Every linked operation
                 must be documented with ``amend_operation`` on the target page.
    :param page: The page this table is rendered on.
    """
    operations = _operations()
    _check_documented({name: name for name in operations}, "amend_operation", link, page)

    rows = []
    for name, op in operations.items():
        label = f"[`{name}`]({link.format(name)})" if link else f"`{name}`"
        summary = _table_cell((inspect.getdoc(op.cls) or "").split("\n\n")[0])
        if op.is_default:
            summary += " *(default)*"
        rows.append((label, summary))
    return "\n".join(_table(("Operation", "Description"), rows))


def amend_operation(name: str) -> str:
    """Renders the docstring of a single amend operation."""
    operations = _operations()
    if name not in operations:
        raise ValueError(f"'{name}' is not an amend operation. Known: {', '.join(operations)}")
    op = operations[name]
    text = _to_markdown(inspect.getdoc(op.cls) or "")
    if op.is_default:
        text += "\n\n*This operation runs by default.*"
    return text


def _nav_pages(items: list[dict[str, Any]]) -> set[str]:
    pages: set[str] = set()
    for item in items:
        if item.get("url"):
            pages.add(str(item["url"]))
        pages |= _nav_pages(item.get("children") or [])
    return pages


def _page(env: "MacroEnv") -> Optional[_Page]:
    if env.page is None:
        return None
    docs_dir = (Path(env.project_dir) / env.conf.get("docs_dir", "docs")).resolve()
    return _Page(
        file=(docs_dir / env.page.path).resolve(),
        docs_dir=docs_dir,
        nav=_nav_pages(env.conf.get("nav") or []),
    )


def define_env(env: "MacroEnv") -> None:
    """Hook called by the macros extension to register the macros."""
    page = _page(env)

    def cli_on_page(
        path: str, description: bool = True, commands_link: Optional[str] = None
    ) -> str:
        return cli(path, description, commands_link, page)

    def amend_operations_on_page(link: str = "#{}") -> str:
        return amend_operations(link, page)

    env.macro(cli_on_page, "cli")
    env.macro(amend_operations_on_page, "amend_operations")
    env.macro(amend_operation)
