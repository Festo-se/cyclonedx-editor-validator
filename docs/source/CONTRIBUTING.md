# Contributing

Welcome to Festo CycloneDX Editor Validator contributing guide, thank you for investing your time in contributing to our project!

To get an overview of the project, read the [documentation](index.md).

## Issues

### Create Issues

Before submitting, please ensure that you are using the latests code by performing a `git pull`, respectively `pip install -upgrade cyclonedx-editor-validator`. Also, please ensure that an issue does not already exists.

Always include your python version number (`python --version`) and the tool version (`cdx-ev --version`).

### Solve Issue

Feel free to assign issues to yourself and make changes to our tool. Please consider the points mentioned [here](#make-changes-to-cyclonedx-editor-validator).

## Make changes to CycloneDX Editor Validator

### Prerequisites

- For compatibility reasons, the code should be compliant to python 3.11 or higher.
- Make sure to use the latest code by performing a `git pull`.
- For a major change it is recommended that you get in touch with us by [creating an issue](#create-issues) to discuss changes prior to dedicating time and resources. This process allows us to better coordinate our efforts and prevent duplication of work.
- Commit your changes using a descriptive commit message that follows our [commit message format](#commit-message-format). The same applies for titles of PRs. This is required as we generate our release notes from these messages.
- Otherwise, feel free to directly [submit a pull request](#submitting-pull-requests).

### Write new commands, options or arguments

Please consider the following rules for commands, options and arguments:

| Argument type              | Style                     | Examples                        |
| -------------------------- | ------------------------- | ------------------------------- |
| Subcommand                 | kebab-case[^1]            | `cdx-ev init-sbom`              |
| Option                     | kebab-case                | `cdx-ev --issues-file`          |
| Option value               | &lt;kebab-case&gt;[^1]    | `cdx-ev --issues-file <file>`   |
| Positional argument        | &lt;snake_case&gt;        | `cdx-ev merge <sbom_file>`      |
| Optional position argument | [&lt;kebab-case&gt;]      | No good examples, yet.          |

[^1]: Avoid more than one word.

The `help` and `description` texts you write for commands, options and arguments are not only shown by `cdx-ev --help`, they also become the command-line reference in the documentation. Write them accordingly and see [Documentation](#documentation) for what else to update.

### Submitting Pull Requests

The following things are to consider before submitting a pull request.

1. All [tests](https://github.com/Festo-se/cyclonedx-editor-validator/tree/main/tests) should be passing.
2. If you provide a new feature also include tests for it.
3. Please ensure that types are correct according to [ty](https://docs.astral.sh/ty/).
4. All submitted code should conform to [PEP8](https://www.python.org/dev/peps/pep-0008/) and [ruff](https://docs.astral.sh/ruff/).
5. The code should be python 3.11 compliant.
6. If your change affects how the tool is used, the [documentation](#documentation) is updated and builds without errors.

### Commit Message Format

The message format was mainly inspired by the [guidelines](https://github.com/angular/angular.js/blob/master/DEVELOPERS.md#-git-commit-guidelines) of Angular.

Please use the following format:

```text
<type>: <subject>

<optional footer with additional details>
```

#### Type

Must be one of the following:

- **feat**: A new feature
- **fix**: A bug fix
- **docs**: Documentation only changes
- **refactor**: A code change that neither fixes a bug nor adds a feature. (e.g., style or performance changes)
- **tests**: Adding missing or correcting existing tests
- **chore**: Changes to the build process or auxiliary tools and libraries such as documentation generation

#### Subject

The subject contains succinct description of the change:

- Use the imperative, present tense: "change" not "changed" nor "changes"
- Don't capitalize first letter
- No dot (.) at the end
- Do not describe the reason of the change, describe the content of the change (what, not why).

#### Examples

`fix: do not add license option to default operations`

`feat: add 'amend' option`

`refactor: apply ruff`

## Setting up the Development Environment

Before you begin, ensure the following are installed:

- Git (for version control)
- Optional: Python 3.11+ (if you plan using `pip` to install `uv`, otherwise `uv` will handle Python installations for you)

### Installing `uv`

If `uv` is not yet installed on your system:

```bash
# macOS / Linux
curl -LsSf https://astral.sh/uv/install.sh | less

# Windows (PowerShell)
powershell -c "irm https://astral.sh/uv/install.ps1 | more"

# Alternatively, via pip (not recommended)
pip install uv
```

This provides `uv`, which automatically handles Python versions, environment creation, dependency resolution, and isolated environments.

**From now on: Do not run Python / pip directly. All Python commands must be run via `uv`.**

### Environment Variables for Corporate Usage

Development in corporate contexts may require special environment variables, such as:

- `PRE_COMMIT_HOME`: Specifies the directory for caching `pre-commit` related files.
- `UV_PYTHON_INSTALL_DIR`: Specifies the directory for storing managed Python installations.
- `UV_PYTHON_BIN_DIR`: Specifies the directory to place links to installed, managed Python executables.
- `UV_PYTHON_CACHE_DIR`: Specifies the directory for caching the archives of managed Python installations before installation.
- `UV_CACHE_DIR`: Specifies the directory for caching instead of the default cache directory.
- `UV_TOOL_BIN_DIR`: Specifies the "bin" directory for installing tool executables.
- `UV_TOOL_DIR`: Specifies the directory where uv stores managed tools.

Example export (assuming git bash):

```bash
export PRE_COMMIT_HOME=C:/opt/corp/pre-commit
export UV_PYTHON_INSTALL_DIR=C:/corp/uv
export UV_PYTHON_BIN_DIR=C:/corp/uv/bin
export UV_PYTHON_CACHE_DIR=C:/corp/uv/cache
export UV_CACHE_DIR=C:/corp/uv/cache
export UV_TOOL_BIN_DIR=C:/corp/uv/tools/bin
export UV_TOOL_DIR=C:/corp/uv/tools
```

You can also maintain a `.bashrc` file that is sourced by your shell as needed.

### Setting Up the Environment

For the creation of the development environment, run the following command:

```bash
# Using uv to install the correct Python version
uv python install 3.11
```

Once inside your project directory:

```bash
# Sync and install all declared dependencies (runtime + dev)
uv sync
```

This creates and populates the local environment based on `pyproject.toml` and `uv.lock`.

If you want to add dependencies, e.g. for development, use:

```bash
uv add --group dev <package-name>
```

We enforce `pre-commit` to run checks (linters, formatters, etc.) prior to each commit. It should be installed **inside the `uv` environment** and registered for the repository.

1. Install `pre-commit` with `uv`:

    ```bash
    uv tool install pre-commit
    ```

2. Register hooks:

    ```bash
    uv run pre-commit install
    ```

3. You can also run all pre-commit checks manually:

    ```bash
    uv run pre-commit run --all-files
    ```

### Typical Workflow and Contribution

1. Clone the repository:

    ```bash
    git clone https://github.com/Festo-se/cyclonedx-editor-validator.git
    ```

2. Develop features / fix bugs.
3. Add tests if necessary.
4. Update the [documentation](#documentation) if necessary.
5. Validate changes locally (tests, linting, formatting, documentation build).

    ```bash
    uv run coverage run -m pytest
    uv run ruff check cdxev tests --fix
    uv run ty check
    uv run pre-commit run --all-files
    uv run zensical build --strict
    ```

6. Commit changes (pre-commit auto-runs).
7. Push and open a pull request.

## Documentation

The [documentation](https://festo-se.github.io/cyclonedx-editor-validator/) is part of the repository and is published with every release. Changes to the tool therefore often require changes to the documentation as well.

### When to update the documentation

Check whether your change affects the documentation, for example if you:

- add, rename or remove a command, subcommand or option,
- change the behavior or output of a command,
- add or change an amend operation,
- fix a bug that was caused by unclear or wrong documentation.

Internal changes, such as refactorings, usually don't require documentation updates.

### Where to make the change

The documentation is written in Markdown in `docs/source` and built with [Zensical](https://zensical.org/), configured in `zensical.toml`.

The command-line reference (usage, descriptions and options) is generated from the `argparse` definitions in `cdxev/__main__.py` and the docstrings of the amend operations by the macros in `docs/macros.py`. Don't repeat that information in the Markdown pages — improve the `help` and `description` texts in the code instead, and both `cdx-ev --help` and the documentation benefit. Use the Markdown pages for everything beyond that, such as explanations, examples and file formats.

Pages using these macros must enable them in their front matter:

```markdown
---
render_macros: true
---

{{ cli("vex list") }}
```

The available macros are `cli(path, description=True, commands_link=None)`, `amend_operations()` and `amend_operation(name)`.

Commands, subcommands and amend operations are listed with links in the documentation, and the build checks that every listed item is documented on the page its link points to. So when you add

- a command, create `docs/source/usage/<command>.md` with `{{ cli("<command>") }}` and add it to the `nav` in `zensical.toml`,
- a subcommand, e.g. for `vex`, add a section with `{{ cli("vex <subcommand>") }}` to its page,
- an amend operation, add a section with `{{ amend_operation("<name>") }}` to `docs/source/usage/amend.md`.

Otherwise the documentation build fails and tells you what is missing.

### Build and preview locally

```bash
# Build and preview with live reload at http://localhost:8000/cyclonedx-editor-validator/
uv run zensical serve

# Build the static site into ./site exactly like the CI does
uv run zensical build --clean --strict
```

The `--strict` build fails on broken links and anchors as well as on invalid macro calls. The CI runs it for every pull request.

### Design

The site uses the Festo corporate design: the Festo font is loaded from `https://www.festo.com/fonts/fonts.css`, and colors, typography and tables are defined in `docs/source/stylesheets/festo.css` based on the design tokens of [Festo UI Web Essentials](https://storybook.festo.design/). Logo and favicon are in `docs/source/assets`.
