# Vordix Security for Claude Code

This plugin checks packages for known vulnerabilities and malware before Claude installs them. It is free and needs no
login. It adds two things in one install:

- **An install check.** Before Claude runs a command such as `npm install`, `pip install` or `cargo add`, a hook reads
  the package names from the command and asks [security.vordix.ai](https://security.vordix.ai) about them.
- **An MCP server** with six tools that only read. Claude can use them to check a list of packages, a manifest or one
  vulnerability.

"No known problem" means that our sources list nothing. It is not proof of safety.

## Install

```text
/plugin marketplace add ao-customer/vordix-security-plugin
/plugin install vordix-security@vordix
```

Did you set up the Vordix Security hook or MCP server by hand before? Remove them first, or each install is checked twice.

## What the install check does

| Answer of the service | What happens |
|---|---|
| Malware | The command is denied. Claude sees the reason. |
| Known vulnerability, or the package or version does not exist | Claude Code asks you. It shows the version to use instead, if there is one. |
| Nothing known about the pinned version | Nothing. Your normal permissions apply. |
| Nothing known, but the pinned version was released less than 3 days ago | A note says what to do, with an older version to take when the service knows a good one. More than 3 such packages get one note together. It never stops or asks. |
| Another result, for example not checked | Your normal permissions apply, with a note. |
| The service knows that records are missing or outdated in its own data | A note with the source and the number. It never stops or asks. |
| No answer within 3 seconds, or rate limited | The command goes on without a check, with a note. |

The hook never approves a command. It reads the command and does not run it. It also checks runners such as `npx`, `bunx`
and `uvx`, because they download a package and start it.

Not checked:

- An install that names no package, such as `npm install`, `npm ci` or `pip install -r requirements.txt`. A note names the
  file. `VORDIX_CHECK_LOCKFILE=1` checks many of them, see below.
- What the hook cannot read, such as a variable or a git repository. A note says so.
- Packages that other packages bring in, and system packages such as `apt install`.
- Script files that install something. Exception: a shell script that the same command writes with a heredoc and starts.

The hook is a safety net, not a sandbox. A command can be written so that the hook does not see the install. The
[documentation](https://security.vordix.ai/docs#hook) has the full list.

Three environment variables change this:

- `VORDIX_CHECK_LOCKFILE=1`: read the lockfile or requirements file on your machine and check its public packages with
  exact versions, up to 1000. The file is not sent. A note says how many packages were not checked, and
  another counts the versions released less than 3 days ago and names some of them.
- `VORDIX_FAIL_CLOSED=1`: ask you when the service does not answer, or when a lockfile check is not complete.
- `VORDIX_SKIP_SCOPES=@mycorp,internal-`: never send these names. `@mycorp` skips the whole scope. A text that ends with
  `-`, `_`, `.`, `:`, `/` or `*` skips each name that starts with it. Any other text skips only that exact name and names
  below it: `acme` skips `acme` and `acme/tool`, but not `acmelib`.

## Needs Node.js

The hook runs with Node.js 18 or later, as `node` on the `PATH`. **Without Node.js, no install is checked by the hook.**
Claude Code then shows a "hook failed" notice and the command goes on. The MCP server works without Node.js.

## What is sent

- **The hook** sends the ecosystem, the package name and the version, for example `npm`, `lodash`, `4.17.21`. It sends no
  file contents, no environment variables, no paths and no URLs. The request also names the hook and its version.
- **Options:** the hook does not send the value of an option, except when the option names a package or its version. After
  an option it does not know, it does not send the next word, and a note says that a package may be missed.
- **Private packages:** the hook does not send these names:
  - npm scopes that your settings send to a private registry (`@scope:registry=...`).
  - All npm or PyPI packages, when your settings name a private default registry or index. A note says so.
  - Go modules that match `GOPRIVATE`, `GONOSUMDB` or `GONOPROXY`, with wildcards such as `*.corp.example.com`.

  It finds the settings in the command, in the environment and in files such as `.npmrc`, `pip.conf` and `uv.toml`. It
  looks in the folders the command uses, in their parent folders and in your home folder. If it cannot read a setting, it
  sends no package of that ecosystem. An example is a value with a variable other than `$HOME` and `$PWD`. If it cannot
  read the registry of one scope, it does not send that scope. If it cannot know the folder, as after `cd "$DIR"`, it
  sends no npm scope. A note says so.
- **Known limits:** the hook does not see these private sources. Name such packages in `VORDIX_SKIP_SCOPES`.
  - `GOPROXY`, and private sources of cargo, gem, composer and dotnet.
  - A source that `poetry add --source` names.
  - Settings in unusual places, or from elsewhere: a repository that the command clones, `npm login`, a script that the
    command loads, or another user of `sudo`.
- **The MCP tools** send what Claude puts into the call: package names and versions, a CVE id, the names of services, or
  the text of a manifest for `check_manifest`.

The service uses a package list or a manifest for that one answer and does not store it.

Our server can ask the public registry, for example npm or PyPI, about a package or the packages that it needs. It sends only
the package name and sometimes the version. Details:
[data and privacy](https://security.vordix.ai/about/data#privacy).

## Tools

| Tool | What it does |
|---|---|
| `check_packages` | Checks up to 200 packages and gives a verdict for each |
| `check_manifest` | Checks a manifest, lockfile or small SBOM (up to 256 KB) |
| `get_package` | Shows one package: its vulnerabilities, fixes and current release |
| `explain_vulnerability` | Explains one CVE or GHSA and if your version is affected |
| `check_stack_news` | Lists security bulletins and incidents of the services you use |
| `find_tools` | Finds a tool for a need, with its official MCP address and source |

## Help

[Documentation](https://security.vordix.ai/docs) · [Contact form](https://vordix.ai/gateway#contact)

[MIT licence](LICENSE). It covers the files of this repository, not the service security.vordix.ai or its data.
