#!/usr/bin/env node
/**
 * Install hook for Claude Code (Bash & PowerShell), Antigravity, Cursor and Windsurf:
 * checks the packages of an install command, or of a runner such as npx or uvx, with Vordix Security before it runs.
 *
 * malware -> denied. vulnerable or nonexistent -> you are asked, with the version to take instead
 * (Windsurf cannot ask: a note). Pinned clean -> silent; released less than 3 days ago -> a note with
 * what to do, never a question. Anything else -> your normal permissions,
 * with a note (Cursor: nothing, a note there needs a permission). Service not reachable within
 * 3 seconds -> the command goes on; this hook never approves a command. Rate limited (HTTP 429)
 * -> with a Retry-After of at most 2 seconds it waits and asks once more; a longer one, or still
 * limited -> it says "rate limited, this install was not checked" at once, as for an unreachable
 * service. So it ends within 8 seconds, inside the 10-second timeout of the published settings.
 * Records that the service knows to be missing or outdated in its own data (data_gap) -> a note with
 * its sentence, never a question, also with VORDIX_FAIL_CLOSED: the packages were checked.
 *
 * Runners (npx, npm exec, npm create, pnpm dlx, yarn dlx, bunx, uvx, uv run --with, pipx run) download a package and
 * start it, so they are checked like an install. A name the runner finds in node_modules/.bin of the folder or a
 * parent up to the repository root is a local program and is skipped, as are paths. An install without a package
 * name (npm ci, pip install -r) is not checked: a note names the file. With VORDIX_CHECK_LOCKFILE=1 the hook reads
 * that lockfile here and checks its public packages with exact versions, up to 1000 and within the same 8 seconds.
 * An install that it sees and cannot read gives a "not checked" note. The text of a heredoc is data, unless a shell
 * reads it or the same command starts the file it goes to. This is a safety net, no sandbox: a command can be written so
 * that the hook does not see the install.
 *
 * The command is only read, never run. Sent: ecosystem, package name and version, nothing else (no paths, URLs,
 * repositories or environment variables; of the options only those that name a package or its version). The word after
 * an option the hook does not know is not sent, because it can be a secret; a note says that a package may be missed.
 * Never sent: npm scopes with a registry of their own that is not public (@scope:registry=...); npm and PyPI packages
 * when a setting names a default registry or an index that is not public, with a note; Go modules that match GOPRIVATE,
 * GONOSUMDB or GONOPROXY (globs for the first elements of the path, as Go reads them); and VORDIX_SKIP_SCOPES: a name
 * with all below it (acme skips acme/x, not acmelib) or a prefix that ends with - / : . _ or * (internal-).
 * It reads these settings from the command, the environment and the files of npm, pnpm, Yarn, Bun, pip, uv and Go in the
 * folders the command uses, their parents and the home folder. A setting it cannot read, such as a value with a variable
 * other than $HOME and $PWD: nothing of that ecosystem (for the registry of one scope: nothing of that scope) is sent,
 * with a note. A folder it cannot know (cd "$DIR", also in a loop): no npm scope is sent, with a note.
 * Not seen, so name such packages in VORDIX_SKIP_SCOPES: GOPROXY; private sources of cargo, gem, composer and dotnet;
 * poetry add --source; and settings that come from elsewhere (a repository the command clones, npm login, a script it
 * loads, another user of sudo).
 * Set VORDIX_FAIL_CLOSED=1 to ask when the service is unreachable or rate limited, or when a lockfile check stays
 * incomplete.
 * One long file on purpose: users copy it as one file.
 * Node 18+ built-ins only, zero dependencies.
 */
import { closeSync, constants, existsSync, fstatSync, openSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs'
import { devNull, homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, normalize, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const URL = (process.env.VORDIX_SECURITY_URL || 'https://security.vordix.ai') + '/mcp'
export const TIMEOUT_MS = 3000
// The longest wait for one more try after HTTP 429: two requests and this wait fit the hook timeout (VOR-1089).
export const MAX_RETRY_AFTER_S = 2
const CLIENT = 'vordix-install-check/0.2.0' // the version of the plugin: the service names packages in groups only for a hook that says one
export const RATE_LIMITED = 'rate limited, this install was not checked'
const MAX_PACKAGES = 20
const MAX_RESPONSE_BYTES = 200_000
const BUDGET_MS = 2 * TIMEOUT_MS + MAX_RETRY_AFTER_S * 1000 // of the whole hook
const LOCAL_MS = 2000 // of the budget, for reading the command and the settings
const MAX_WORD = 600 // letters of an argument that can name a package
const MAX_FOLDERS = 50 // of one command, whose settings are read
const MAX_GLOBS = 500 // different patterns of private Go modules; with more, no Go module is sent
const MAX_PATH = 4096
const MAX_SETTINGS_BYTES = 1_000_000
const MAX_LOCK_BYTES = 5_000_000
const MAX_LOCK_PACKAGES = 1000
const LOCK_BATCH = 200 // the most one check_packages call takes
const MAX_LOCK_FINDINGS = 8 // named in the answer; the others are counted
const MAX_YOUNG = 3 // versions under 3 days old with a note of their own, of a command or of a lockfile; more get one together
const MAX_YOUNG_NAMES = 5 // in that one
const MAX_DEPTH = 4 // of scripts inside scripts
const PUBLIC_NPM_HOSTS = new Set(['registry.npmjs.org', 'registry.yarnpkg.com', 'registry.npmmirror.com'])
const PUBLIC_PYPI_HOSTS = new Set(['pypi.org', 'pypi.python.org', 'files.pythonhosted.org'])

const setOf = (...texts) => new Set(texts.join(' ').split(' '))

const PREFIXES = setOf('sudo command builtin env time nohup exec then do else elif if while until ! { } timeout nice ionice stdbuf setsid doas corepack xargs coproc')
const NONE = new Set()
// The options of a prefix that take a value.
const PREFIX_VALUED = new Map(Object.entries({
  sudo: setOf('-u -g -C -D -h -p -r -t -T -U -R --user --group --chdir --chroot --host --prompt'),
  env: setOf('-u -C -S -a --unset --chdir --split-string --argv0'),
  time: setOf('-f -o --format --output'),
  exec: setOf('-a'),
  timeout: setOf('-k -s --kill-after --signal'),
  nice: setOf('-n --adjustment'),
  ionice: setOf('-c -n --class --classdata'),
  stdbuf: setOf('-i -o -e --input --output --error'),
  doas: setOf('-u -C'),
  xargs: setOf('-I -n -P -L -d -s -E -a --max-args --max-procs --max-lines --delimiter --max-chars --arg-file'),
}))
const PREFIX_FOLDERS = new Map([['sudo', setOf('-D --chdir')], ['env', setOf('-C --chdir')]]) // the command starts in this folder
const BLOCKS = setOf('function try catch finally foreach-object %') // name { command
const BLOCK_ENDS = new Map([['if', 'fi'], ['for', 'done'], ['while', 'done'], ['until', 'done'], ['select', 'done'], ['case', 'esac'], ['{', '}']])
const RUNNER_VALUED = {
  conda: setOf('-n --name -p --prefix --cwd'),
  mamba: setOf('-n --name -p --prefix --cwd -r --root-prefix'),
  micromamba: setOf('-n --name -p --prefix --cwd -r --root-prefix'),
}
const NPM_VERBS = 'install i add in ins inst insta instal isnt isnta isntal isntall install-test it update upgrade up udpate'
// The package managers: their ecosystem and the verbs that install the packages they name.
const MANAGERS = {
  npm: ['npm', setOf(NPM_VERBS)], pnpm: ['npm', setOf(NPM_VERBS)], yarn: ['npm', setOf(NPM_VERBS)], bun: ['npm', setOf(NPM_VERBS, 'a')],
  pip: ['pypi', setOf('install add')], uv: ['pypi', setOf('install add')], poetry: ['pypi', setOf('install add')], pipx: ['pypi', setOf('install add')],
  cargo: ['crates.io', setOf('add install')], go: ['go', setOf('get install')], gem: ['rubygems', setOf('install i')],
  composer: ['packagist', setOf('require')], dotnet: ['nuget', setOf('add')],
}
const GROUPS = setOf('global workspace pip tool package') // yarn global add, uv pip install

// Installs without a package name: the verbs ('' is the tool alone) and the files they read, the best first.
const NAMELESS = {
  npm: [setOf('install i add in ins inst insta instal isnt isnta isntal isntall install-test it ci clean-install ic install-clean isntall-clean install-ci-test cit clean-install-test sit'),
    ['npm-shrinkwrap.json', 'package-lock.json', 'package.json']],
  pnpm: [setOf('install i ci'), ['pnpm-lock.yaml', 'package.json']],
  yarn: [setOf('install', ''), ['yarn.lock', 'package.json']],
  bun: [setOf('install i ci'), ['bun.lock', 'bun.lockb', 'package.json']],
  uv: [setOf('sync'), ['uv.lock', 'pyproject.toml']],
  poetry: [setOf('install sync'), ['poetry.lock', 'pyproject.toml']],
}
const UPDATES = setOf('update upgrade up udpate') // they resolve the manifest anew

// The options of every tool, without their dashes: *_VALUES take a value, *_SWITCHES (also as --no-x) take none. The hook
// must know them, because the value of an option is no package and never leaves this machine. From each tool's own source:
// npm (@npmcli/config definitions and shorthands, bin/npx-cli.js), pnpm (config types), Yarn 1 and later, bun (its
// clap parameters), pip (cmdoptions.py), uv and cargo (clap arguments), poetry, pipx, gem, go, composer, dotnet.
const NPM_VALUES = '_auth access also audit-level auth-type before browser ca cache cache-max cache-min cafile call c cert cidr cpu depth diff diff-dst-prefix '
  + 'diff-src-prefix diff-unified editor enjoy-by expect-result-count fetch-retries fetch-retry-factor fetch-retry-maxtimeout fetch-retry-mintimeout '
  + 'fetch-timeout git globalconfig heading https-proxy include init-author-email init-author-name init-author-url init-license init-module init-type '
  + 'init-version init.author.email init.author.name init.author.url init.license init.module init.version install-strategy key libc local-address location '
  + 'L lockfile-version loglevel logs-dir logs-max maxsockets message m node-options noproxy omit only os otp package pack-destination prefix C preid '
  + 'provenance-file proxy registry reg replace-registry-host save-prefix sbom-format sbom-type scope script-shell searchexclude searchlimit searchopts '
  + 'searchstaleness shell tag tag-version-prefix umask user-agent userconfig viewer which workspace w allow-directory allow-file allow-git allow-remote '
  + 'allow-scripts edit-dir expires extension-file global-ignore-file min-release-age min-release-age-exclude name node-gyp orgs orgs-permission packages '
  + 'packages-and-scopes-permission password patches-dir scopes to token-description'
const NPM_SWITCHES = 'all allow-same-version allow-scripts-pending allow-scripts-pin allow-unused-patches audit bin-links bypass-2fa color commit-hooks '
  + 'dangerously-allow-all-scripts description dev diff-ignore-all-space diff-name-only diff-no-prefix diff-text dry-run engine-strict expect-results force '
  + 'foreground-scripts format-package-lock fund git-tag-version global global-style if-present ignore-existing ignore-extension ignore-patch-failures '
  + 'ignore-scripts include-attestations include-staged include-workspace-root init-private install-links json keep-edit-dir legacy-bundling '
  + 'legacy-peer-deps link long offline omit-lockfile-registry-resolved optional package-lock package-lock-only packages-all parseable prefer-dedupe '
  + 'prefer-offline prefer-online production progress provenance read-only rebuild-bundle save save-bundle save-dev save-exact save-optional save-peer '
  + 'save-prod shrinkwrap sign-git-commit sign-git-tag strict-allow-scripts strict-npmrc strict-peer-deps strict-ssl timing unicode update-notifier usage '
  + 'version versions workspaces workspaces-update yes d dd ddd quiet q s silent verbose desc help local no porcelain readonly iwr a f g l S B D E O P H h '
  + 'v ws y n p'
const PNPM_VALUES = 'package allow-build C dir reporter registry loglevel filter F filter-prod cpu os libc use-node-version cache-dir child-concurrency '
  + 'merge-git-branch-lockfiles-branch-pattern config-dir fetch-timeout fetch-retries fetching-concurrency git-shallow-hosts global-bin-dir global-dir '
  + 'global-path global-pnpmfile hoist-pattern lockfile-dir lockfile-directory maxsockets modules-cache-max-age dlx-cache-max-age modules-dir '
  + 'network-concurrency node-linker noproxy npm-path only-built-dependencies pack-gzip-level package-import-method patches-dir pnpmfile '
  + 'public-hoist-pattern publish-branch resolution-mode script-shell state-dir store-dir virtual-store-dir virtual-store-dir-max-length '
  + 'peers-suffix-max-length workspace-concurrency workspace-packages test-pattern changed-files-ignore-pattern save-prefix save-catalog-name tag otp '
  + 'userconfig proxy https-proxy ca cafile cert key'
const PNPM_SWITCHES = 'auto-install-peers bail merge-git-branch-lockfiles deploy-all-files dedupe-peer-dependents dedupe-direct-deps dedupe-injected-deps '
  + 'disallow-workspace-cycles enable-modules-dir enable-pre-post-scripts exclude-links-from-lockfile extend-node-path force-legacy-deploy frozen-lockfile '
  + 'git-checks git-branch-lockfile hoist hoist-workspace-packages ignore-compatibility-db ignore-dep-scripts ignore-pnpmfile ignore-workspace '
  + 'ignore-workspace-cycles ignore-workspace-root-check include-workspace-root inject-workspace-packages legacy-dir-filtering link-workspace-packages '
  + 'lockfile lockfile-include-tarball-url lockfile-only manage-package-manager-versions offline package-manager-strict package-manager-strict-version '
  + 'prefer-frozen-lockfile prefer-offline prefer-symlinked-executables prefer-workspace-packages recursive-install resolve-peers-from-workspace-root '
  + 'aggregate-output reporter-hide-prefix save-peer save-workspace-protocol shamefully-flatten shamefully-hoist shared-workspace-lockfile shell-emulator '
  + 'side-effects-cache side-effects-cache-readonly symlink sort stream strict-store-pkg-content-check strict-peer-dependencies use-beta-cli '
  + 'use-running-store-server use-store-server use-stderr verify-deps-before-run verify-store-integrity workspace-root embed-readme update-notifier '
  + 'registry-supports-time-field fail-if-no-match color save save-dev save-prod save-optional save-exact save-catalog recursive workspace fix-lockfile '
  + 'resolution-only dev prod production optional global force ignore-scripts latest interactive long parseable help version yes y strict-peer-deps '
  + 'strict-ssl silent verbose quiet json shell-mode c s d dd ddd L r q h H v f l p g S D P E O w i'
const YARN_VALUES = 'use-yarnrc link-folder global-folder modules-folder preferred-cache-folder cache-folder mutex cwd proxy https-proxy registry network-concurrency '
  + 'network-timeout otp mode tag prefix scope pattern'
const YARN_SWITCHES = 'default-rc verbose offline prefer-offline enable-pnp pnp disable-pnp strict-semver json ignore-scripts har ignore-platform ignore-engines '
  + 'ignore-optional force skip-integrity-check check-files bin-links flat lockfile pure-lockfile frozen-lockfile update-checksums link-duplicates silent s '
  + 'quiet q progress non-interactive node-version-check focus W ignore-workspace-root-check D dev P peer O optional E exact T tilde A audit F fixed C '
  + 'caret prefer-dev i interactive cached time-gate immutable immutable-cache refresh-lockfile check-cache check-resolutions inline-builds latest L '
  + 'recursive R help h version v'
const BUN_VALUES = 'ca cafile cache-dir cwd backend registry concurrent-scripts network-concurrency omit linker minimum-release-age cpu os filter F env-file'
const BUN_SWITCHES = 'yarn y production p save dry-run frozen-lockfile force f cache silent quiet verbose progress summary verify offline prefer-offline ignore-scripts '
  + 'trust global g save-text-lockfile lockfile-only help h dev d D optional peer exact E analyze a only-missing catalog bun b development version v'
const PIP_VALUES = 'python progress-bar log log-file local-log keyring-provider proxy retries resume-retries timeout default-timeout cert client-cert i index-url pypi-url '
  + 'src source source-dir source-directory platform python-version implementation abi cache-dir group C config-settings root-user-action hash path exclude '
  + 'use-feature use-deprecated exists-action extra-index-url f find-links uploaded-prior-to trusted-host c constraint build-constraint r requirement '
  + 'requirements-from-script e editable no-binary only-binary all-releases only-final refresh-package t target root prefix upgrade-strategy report '
  + 'global-option install-option'
const PIP_SWITCHES = 'h help debug isolated require-virtualenv require-venv break-system-packages v verbose color V version q quiet input proxy-env index cache-dir deps '
  + 'dependencies only-deps only-dependencies ignore-requires-python build-isolation check-build-dependencies use-pep517 clean pre json '
  + 'disable-pip-version-check require-hashes python-version-warning prefer-binary dry-run user U upgrade force-reinstall I ignore-installed compile '
  + 'warn-script-location warn-conflicts'
const UV_VALUES = 'from w with with-editable with-executables-from with-requirements c constraints b build-constraints overrides excludes env-file python-platform '
  + 'torch-backend index default-index i index-url extra-index-url f find-links index-strategy keyring-provider P upgrade-package upgrade-group resolution '
  + 'prerelease prerelease-package fork-strategy exclude-newer exclude-newer-package no-sources-package reinstall-package link-mode C config-setting '
  + 'config-settings config-settings-package no-build-isolation-package no-build-package no-binary-package cache-dir refresh-package p python '
  + 'python-version color allow-insecure-host directory project config-file extra no-extra group no-group only-group package no-editable-package '
  + 'python-preference preview-features output-format no-install-package'
const UV_SWITCHES = 'isolated env-file lfs index U upgrade sources reinstall compile-bytecode build-isolation build binary n cache refresh managed-python python-downloads '
  + 'q quiet v verbose system-certs native-tls offline progress config preview help h V version dev raw workspace sync locked frozen active install-project '
  + 'install-workspace install-local editable e all-extras only-dev default-groups all-groups inexact exact dry-run all-packages check force no-project'
const POETRY_VALUES = 'group G extras E python platform markers source with without only directory C project P'
const POETRY_SWITCHES = 'dev D editable e allow-prereleases dry-run lock sync root no-directory all-extras all-groups only-root compile quiet q ansi interaction no-interaction '
  + 'n plugins cache verbose v help h version V'
const PIPX_VALUES = 'spec with python python-args fetch-python index-url i pip-args backend cooldown suffix preinstall app upgrade-strategy'
const PIPX_SWITCHES = 'cache refresh path-check path pypackages verbose v quiet q global skip-maintenance editable e system-site-packages fetch-missing-python force f '
  + 'upgrade include-deps help h version'
const CARGO_VALUES = 'features F rename manifest-path package p path base git branch tag rev registry index target root jobs j profile target-dir message-format bin example '
  + 'color C Z config token explain lockfile-path version vers'
const CARGO_SWITCHES = 'default-features optional public dev D build B dry-run n ignore-rust-version quiet q verbose v locked offline frozen force f track bins examples '
  + 'all-features keep-going debug release r timings list help h V'
const GO_VALUES = 'C o p asmflags compiler buildmode gcflags gccgoflags mod modfile overlay installsuffix ldflags pgo pkgdir tags toolexec debug-actiongraph '
  + 'debug-runtime-trace debug-trace covermode coverpkg coverprofile'
const GO_SWITCHES = 'a n x v asan msan race buildvcs json linkshared trimpath work cover modcacherw d u t tool'
const GEM_VALUES = 'install-dir i bindir n build-jobs j document build-root file g without target-rbconfig trust-policy P platform ruby-abi version v source s '
  + 'bulk-threshold B http-proxy p config-file'
const GEM_SWITCHES = 'document http-proxy vendor N env-shebang E force f wrappers w ignore-dependencies format-executable user-install development development-all '
  + 'conservative minimal-deps post-install-message default explain lock suggestions build-extension install-plugin local l remote r both b clear-sources '
  + 'update-sources u prerelease pre ri rdoc help h verbose V quiet q silent backtrace debug norc'
const COMPOSER_VALUES = 'working-dir d prefer-install audit-format ignore-platform-req apcu-autoloader-prefix'
const COMPOSER_SWITCHES = 'dev dry-run prefer-source prefer-dist fixed suggest progress update install audit security-blocking blocking cooldown update-no-dev '
  + 'update-with-dependencies w update-with-all-dependencies W with-dependencies with-all-dependencies ignore-platform-reqs prefer-stable prefer-lowest '
  + 'minimal-changes m sort-packages optimize-autoloader o classmap-authoritative a apcu-autoloader quiet q ansi interaction no-interaction n verbose v '
  + 'profile plugins scripts cache help h version V'
const DOTNET_VALUES = 'framework f project package-directory source s version v'
const DOTNET_SWITCHES = 'interactive no-restore n restore prerelease help h'

/**
 * How a tool reads its options. nopt: the option parser of npm and pnpm; npmrc: --//host/:_authToken and
 * --@scope:registry take a value (with nopt too); attached: -wX is -w X; folders: options that
 * name the folder; files: requirement files; names: options that add packages; version: one version for all packages;
 * ends: what follows -- is for another program; dashes: a value can start with a dash.
 */
const options = (values, switches, more) => ({ values: setOf(values), switches: setOf(switches), ...more })
const UV_MORE = { attached: true, folders: setOf('directory project'), files: setOf('r requirement requirements with-requirements'), names: setOf('w with with-executables-from from') }
const OPTIONS = {
  'npm': options(NPM_VALUES, NPM_SWITCHES, { nopt: true, folders: setOf('prefix C') }),
  'pnpm': options(PNPM_VALUES, PNPM_SWITCHES, { nopt: true, folders: setOf('C dir') }),
  'yarn': options(YARN_VALUES, YARN_SWITCHES, { folders: setOf('cwd') }),
  'bun': options(BUN_VALUES, BUN_SWITCHES, { attached: true, folders: setOf('cwd') }),
  'pip': options(PIP_VALUES, PIP_SWITCHES, { attached: true, files: setOf('r requirement requirements') }),
  'uv': options(`${UV_VALUES} r requirements requirement m marker optional bounds rev tag branch script`, UV_SWITCHES, UV_MORE),
  'uv pip': options(`${UV_VALUES} r requirements requirement e editable cert t target prefix no-binary only-binary`,
    `${UV_SWITCHES} deps require-hashes verify-hashes system break-system-packages strict user allow-empty-requirements`, UV_MORE),
  'poetry': options(POETRY_VALUES, POETRY_SWITCHES, { attached: true, folders: setOf('C directory P project') }),
  'pipx': options(PIPX_VALUES, PIPX_SWITCHES, { attached: true, names: setOf('preinstall') }),
  'cargo': options(CARGO_VALUES, CARGO_SWITCHES, { attached: true, version: setOf('version vers') }),
  'go': options(GO_VALUES, GO_SWITCHES, { dashes: true }),
  'gem': options(GEM_VALUES, GEM_SWITCHES, { attached: true, ends: true, version: setOf('version v') }),
  'composer': options(COMPOSER_VALUES, COMPOSER_SWITCHES, { attached: true }),
  'dotnet': options(DOTNET_VALUES, DOTNET_SWITCHES, { attached: true, version: setOf('version v') }),
}

/**
 * How a runner reads its line, on top of the options. from: options that name the package instead of the first word;
 * with: options that add packages; first: options end at the first word; create: the package is create-<word>.
 */
const runner = (eco, values, switches, more) => ({ eco, single: true, from: setOf('package'), with: new Set(), ...options(values, switches), ...more })
const RUNNERS = {
  'npx': runner('npm', `${NPM_VALUES} p n node-arg npm`, `${NPM_SWITCHES} install always-spawn shell-auto-fallback`, { first: true, npmrc: true, from: setOf('package p') }),
  'npm exec': runner('npm', NPM_VALUES, NPM_SWITCHES, { nopt: true }), // here -p is --parseable
  'npm create': runner('npm', NPM_VALUES, NPM_SWITCHES, { nopt: true, create: true, from: new Set() }),
  'pnpm dlx': runner('npm', PNPM_VALUES, PNPM_SWITCHES, { nopt: true, first: true }),
  'pnpm create': runner('npm', PNPM_VALUES, PNPM_SWITCHES, { nopt: true, first: true, create: true, from: new Set() }),
  'yarn dlx': runner('npm', `${YARN_VALUES} package p`, YARN_SWITCHES, { first: true, from: setOf('package p') }),
  'yarn create': runner('npm', YARN_VALUES, YARN_SWITCHES, { first: true, create: true, from: new Set() }),
  'bunx': runner('npm', `${BUN_VALUES} package p`, `${BUN_SWITCHES} install use-system-ca use-openssl-ca use-bundled-ca revision`, { first: true, from: setOf('package p') }),
  'bun create': runner('npm', BUN_VALUES, `${BUN_SWITCHES} install git package-json open`, { first: true, create: true, from: new Set() }),
  'uvx': runner('pypi', UV_VALUES, UV_SWITCHES, { first: true, attached: true, from: setOf('from'), with: setOf('w with') }),
  'uv run': runner('pypi', UV_VALUES, `${UV_SWITCHES} m module s script gui-script`, { first: true, attached: true, from: new Set(), with: setOf('w with') }),
  'pipx run': runner('pypi', PIPX_VALUES, PIPX_SWITCHES, { first: true, attached: true, from: setOf('spec'), with: setOf('with') }),
}
const DIRECT = new Map([['npx', 'npx'], ['pnpx', 'pnpm dlx'], ['pnx', 'pnpm dlx'], ['bunx', 'bunx'], ['uvx', 'uvx']])
// npm also takes the unique beginnings of its commands.
const VERBS = {
  npm: new Map([...['x', 'exe', 'exec'].map(v => [v, 'npm exec']), ...['cr', 'cre', 'crea', 'creat', 'create', 'ini', 'init', 'inn', 'inni', 'innit'].map(v => [v, 'npm create'])]),
  pnpm: new Map([['dlx', 'pnpm dlx'], ['create', 'pnpm create']]),
  yarn: new Map([['dlx', 'yarn dlx'], ['create', 'yarn create']]),
  bun: new Map([['x', 'bunx'], ['create', 'bun create'], ['c', 'bun create']]),
  uv: new Map([['run', 'uv run']]),
  pipx: new Map([['run', 'pipx run']]),
}
const REQUIREMENTS = setOf('with-requirements')
const CALL = setOf('call c')
const DIRECTORY = setOf('directory')
const EDITABLE = setOf('e editable')
const RUNNER_FOLDERS = { npm: setOf('prefix C dir cwd'), pypi: setOf('directory project') }
// An install or a runner in a text the hook cannot split into words.
const INSTALL_TEXT = new RegExp(String.raw`(?:^|[^\w.-])(?:(?:npx|pnpx|pnx|bunx|uvx)(?:\.(?:cmd|exe))?\s`
  + String.raw`|(?:npm|pnpm|pn|yarn|bun)(?:\.(?:cmd|exe))?\s+(?:\S+\s+){0,4}?(?:install|i|add|ci|exec|x|dlx|create|init|update|upgrade|up)(?![\w-])`
  + String.raw`|(?:pip[\d.]*|pipx|uv|poetry|cargo|go|gem|composer|dotnet)(?:\.exe)?\s+(?:\S+\s+){0,4}?(?:install|add|get|require|sync)(?![\w-])`
  + String.raw`|(?:uv|pipx)(?:\.exe)?\s+(?:\S+\s+){0,4}?run(?![\w-]))`, 'i')

/** The time for reading the command and the files on this machine is over. */
class TimeLimit extends Error {}
let readUntil = Infinity // set by the run; the second line of defence against hostile input
function inTime() {
  if (Date.now() > readUntil) throw new TimeLimit('time limit')
}

const OPERATOR = /&>>?|>>?&?|<<<|<<-?|<&?|&&?|\|\|?|[;()\n]/y
const PLAIN = /[^\s\\'"`$#&<>|;()]+/y // letters without a meaning for the shell
const HEREDOC = /<<(-?)[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|(\\?)([^\s;&|<>()'"`\\]+))/y

function toolName(word) {
  return basename(word.replace(/\\/g, '/')).replace(/\.(?:exe|cmd|bat|ps1)$/i, '').toLowerCase()
}

/** Where the lines of a text start, by their text; `tabs`: without the tabs at the start, as <<- reads the end line. */
function lineStarts(s, tabs) {
  const starts = new Map()
  let start = 0
  for (const line of s.split('\n')) {
    const key = (tabs ? line.replace(/^\t+/, '') : line).replace(/\r$/, '')
    if (!starts.has(key)) starts.set(key, { list: [], next: 0 })
    starts.get(key).list.push(start)
    start += line.length + 1
  }
  return starts
}

/** Keep the texts of the heredocs that wait at the newline `i`; the index of the last newline they take. */
function readHeredocs(shape, i) {
  let at = i + 1
  for (const { end, tabs, expands, from } of shape.waiting) {
    shape.lines[tabs] ??= lineStarts(shape.s, tabs)
    const found = shape.lines[tabs].get(end)
    while (found && found.list[found.next] < at) found.next++
    const stop = found?.list[found.next]
    if (stop === undefined) continue // no end: its text is read as commands
    shape.docs.set(from, { text: shape.s.slice(at, stop), expands })
    const newline = shape.s.indexOf('\n', stop)
    at = newline < 0 ? shape.s.length + 1 : newline + 1
  }
  shape.waiting = []
  if (at > i + 1) shape.skips.set(i, at - 1)
  return at > i + 1 ? at - 1 : i + 1
}

/** One step inside double quotes or a heredoc: the index after it. */
function stepText({ s, stack }, i) {
  if (s[i] === '\\') return i + 2
  if (s[i] === '"' && stack.at(-1).kind === '"') stack.pop()
  if (s[i] !== '$' || s[i + 1] !== '(') return s[i] === '`' ? afterBackticks(s, i) : i + 1
  stack.push({ kind: '(', open: i + 1, inside: true, sum: s[i + 2] === '(' })
  return i + 2
}

/** The index after `...`; a backtick at the end of a line continues it in PowerShell. */
function afterBackticks(s, i) {
  const end = /[\r\n]/.test(s[i + 1] ?? '') ? -1 : s.indexOf('`', i + 1)
  return end < 0 ? i + 1 : end + 1
}

/** Whether the # at i starts a comment: it is at the start of a word. */
function startsComment({ s, closed }, i) {
  return i === 0 || (/[\s;()&|<>]/.test(s[i - 1]) && closed !== i - 1)
}

/** One step between commands and words: the index after it; -1 for a quote that does not close. */
function stepCommand(shape, i) {
  const { s, stack } = shape
  const ch = s[i]
  if (ch === '\\') return s.startsWith('\r\n', i + 1) ? i + 3 : i + 2
  if (ch === "'") return s.indexOf("'", i + 1) + 1 || -1
  if (ch === '"') stack.push({ kind: '"' })
  if (ch === '`') return /^`\r?\n/.test(s.slice(i, i + 3)) ? s.indexOf('\n', i) + 1 : afterBackticks(s, i)
  if (ch === '\n' && shape.waiting.length) return readHeredocs(shape, i)
  if (ch === '#' && startsComment(shape, i)) {
    const end = s.indexOf('\n', i)
    return end < 0 ? s.length : end
  }
  if (ch === '<') return stepHeredoc(shape, i)
  if (ch === ')') closeParen(shape, i)
  const inside = ch === '$' && s[i + 1] === '('
  if (!inside && ch !== '(') return i + 1
  const open = inside ? i + 1 : i
  stack.push({ kind: '(', open, inside, sum: stack.at(-1).sum || s[open + 1] === '(' })
  return open + 1
}

function closeParen(shape, i) {
  if (shape.stack.length < 2) return
  const { open, inside } = shape.stack.pop()
  shape.close.set(open, i)
  if (inside) shape.closed = i
}

/** Note a heredoc that starts at `i`: its text follows after the end of this line. */
function stepHeredoc(shape, i) {
  if (shape.s.startsWith('<<<', i)) return i + 3
  HEREDOC.lastIndex = i
  const m = shape.stack.at(-1).sum ? null : HEREDOC.exec(shape.s) // $((1<<2)) is a sum
  if (!m) return i + 1
  shape.waiting.push({ end: m[2] ?? m[3] ?? m[5], tabs: m[1] === '-', expands: m[5] !== undefined && !m[4], from: i })
  return i + m[0].length
}

/**
 * Where the parentheses close and which lines are the text of a heredoc; null for a quote that does not close.
 * `kind`: '<' for the text of a heredoc, in which only substitutions are read.
 */
function shapeOf(s, kind = '') {
  const shape = { s, stack: [{ kind }], close: new Map(), docs: new Map(), skips: new Map(), waiting: [], lines: {}, closed: -1 }
  let steps = 0
  for (let i = 0; i < s.length;) {
    if (++steps % 4096 === 0) inTime()
    const inText = shape.stack.at(-1).kind === '"' || shape.stack.at(-1).kind === '<'
    i = inText ? stepText(shape, i) : stepCommand(shape, i)
    if (i < 0) return null
    if (inText || i >= s.length) continue
    PLAIN.lastIndex = i
    i += PLAIN.exec(s)?.[0].length ?? 0
  }
  return shape.stack.some(frame => frame.kind === '"') ? null : shape
}

/** The command substitution, $(...) or `...`, that starts at `i`: [inner text, its last index], or null. */
function substitution(s, i, close) {
  if (s[i] === '$' && close.has(i + 1)) return [s.slice(i + 2, close.get(i + 1)), close.get(i + 1)]
  const end = s[i] === '`' ? afterBackticks(s, i) - 1 : -1
  return end > i ? [s.slice(i + 1, end), end] : null
}

/** The scripts that the shell runs while it reads the text of a heredoc; null when it cannot be read. */
function scriptsIn(text) {
  const shape = shapeOf(text, '<')
  if (!shape) return null
  const scripts = []
  for (const mark = /\\[^]|\$\(|`/g; ;) {
    const m = mark.exec(text)
    if (!m) return scripts
    const inner = m[0][0] === '\\' ? null : substitution(text, m.index, shape.close)
    if (!inner) continue
    scripts.push(inner[0])
    mark.lastIndex = inner[1] + 1
  }
}

/** What stands at `i` outside of a word's plain letters: { add, to } for a part of the word, { gap, to } between words. */
function pieceAt(s, i, quote, read) {
  const inner = substitution(s, i, read.close)
  if (inner) {
    read.scripts.push(inner[0])
    return { add: s.slice(i, inner[1] + 1), to: inner[1] + 1 }
  }
  const line = s[i] === '\\' || s[i] === '`' ? /^\r?\n/.exec(s.slice(i + 1, i + 3)) : null
  if (line) return quote ? { add: ' ', to: i + 1 + line[0].length } : { gap: true, to: i + 1 + line[0].length }
  if (s[i] === '\\' && i + 1 < s.length && (quote ? '"\\$`' : '"\'\\$`').includes(s[i + 1])) return { add: s[i + 1], to: i + 2 }
  if (quote) return { add: s[i], to: i + 1 }
  if (s[i] === "'") {
    const end = s.indexOf("'", i + 1)
    return end < 0 ? { broken: true, to: s.length } : { add: s.slice(i + 1, end), to: end + 1 }
  }
  if (/[ \t\r]/.test(s[i])) return { gap: true, to: i + 1 }
  OPERATOR.lastIndex = i
  const operator = OPERATOR.exec(s)?.[0]
  return operator ? { gap: true, operator, to: i + operator.length } : { add: s[i], to: i + 1 }
}

/** Close the word that is being read. */
function endWord(read) {
  if (read.word !== null) read.tokens.push({ text: read.word, operator: false })
  read.word = null
}

/** Read the piece at i into the word or the tokens of `read`; the index after it, -1 for a quote that does not close. */
function readPiece(s, i, read, shape) {
  PLAIN.lastIndex = i
  const plain = PLAIN.exec(s)?.[0]
  if (plain || s[i] === '"') {
    if (!plain) read.quote = !read.quote
    read.word = (read.word ?? '') + (plain ?? '')
    return i + (plain?.length ?? 1)
  }
  const at = s[i] === '#' && read.word === null ? s.indexOf('\n', i) : i
  if (at < 0) return s.length
  const piece = pieceAt(s, at, read.quote, read)
  if (piece.broken) return -1
  if (!piece.gap) read.word = (read.word ?? '') + piece.add
  else endWord(read)
  if (piece.operator) read.tokens.push({ text: piece.operator, operator: true, doc: shape.docs.get(at) })
  return piece.operator === '\n' ? shape.skips.get(at) ?? piece.to : piece.to
}

/** Words and operators ({ text, operator, doc }) and the scripts inside substitutions; null for a quote that does not close. */
function tokenize(s) {
  const shape = shapeOf(s)
  if (!shape) return null
  const read = { tokens: [], scripts: [], close: shape.close, word: null, quote: false }
  for (let i = 0, steps = 0; i < s.length;) {
    if (++steps % 4096 === 0) inTime()
    i = readPiece(s, i, read, shape)
    if (i < 0) return null
  }
  endWord(read)
  return read.quote ? null : read
}

/** The commands of `{ cd a } else { cd b }` in PowerShell, where a block ends without a ; before it. */
function splitBlocks(words) {
  if (!words.includes('}')) return [words]
  const parts = [[]]
  for (const [i, word] of words.entries()) {
    if (word === '}' && parts.at(-1).length && ['}', 'else', 'elseif', 'catch', 'finally'].includes((words[i + 1] ?? '}').toLowerCase())) parts.push([])
    parts.at(-1).push(word)
  }
  return parts
}

/**
 * Split a shell or PowerShell command line into its simple commands.
 *
 * @param {string} text - The command line.
 * @returns {{ list: { words: string[], after: string, docs: object[], files: string[] }[], scripts: string[] } | null}
 *   The words of each command, the operator after it (no words: a parenthesis), its heredocs and the files it writes, and
 *   the scripts in substitutions. Null for a quote that does not close.
 */
export function commands(text) {
  const read = tokenize(text)
  if (!read) return null
  const list = []
  let words = []
  let docs = []
  let files = []
  let redirection = '' // its file is the next word
  for (const { text: token, operator, doc } of [...read.tokens, { text: ';', operator: true }]) {
    if (!operator) {
      if (!redirection) words.push(token)
      else if (redirection.includes('>') && !redirection.endsWith('&')) files.push(token)
      redirection = ''
      continue
    }
    redirection = /[<>]/.test(token) ? token : ''
    if (redirection) {
      if (doc) docs.push(doc)
      if (/^\d+$/.test(words.at(-1) ?? '')) words.pop() // 2>&1
      continue
    }
    if (words.length || docs.length) {
      const parts = splitBlocks(words)
      const last = parts.pop()
      for (const part of parts) list.push({ words: part, after: ';', docs: [], files: [] })
      list.push({ words: last, after: token, docs, files })
    }
    if (token === '(' || token === ')') list.push({ words: [], after: token, docs: [], files: [] })
    words = []
    docs = []
    files = []
  }
  return { list, scripts: read.scripts }
}

/** Whether a text is a version, a range or a tag, and no path, URL, repository or option. */
function isVersion(eco, text) {
  if (text.length > 100 || !/^[\w.+~^<>=|*!,@ -]+$/.test(text)) return false
  if (eco === 'packagist') return !/(?:^| )-[^ ]/.test(text)
  if (eco !== 'pypi' && /^[A-Za-z][\w.-]*$/.test(text)) return true // a tag, such as next
  return text.split(/[ ,|]+/).every(part => /^[\^~<>=!]*(?:v?\d[\w.!+*-]*|[xX*][.xX*]*|-)?$/.test(part))
}

const NAMES = {
  npm: /^((?:@[\w.~-]+\/)?[\w.~-]+)(?:@(.+))?$/, pypi: /^([\w.-]+)(?:\[[^\]]*\])?\s*(?:(?:===?|@)\s*(.+)|([<>=~!].*))?$/,
  packagist: /^([\w.-]+\/[\w.-]+)(?:[:=](.+))?$/, rubygems: /^([\w.-]+)(?:[:=](.+))?$/, go: /^([\w./~-]+)(?:@(.+))?$/,
}

/** Parse one package argument into [name, version|null], or null for paths, URLs, repositories and what is no version. */
export function spec(eco, text) {
  if (text.length > MAX_WORD || /^-|:\/\/|^git[+@:]|^(?:file|link|github|gitlab|workspace|path):|^[./~]|\.(?:tgz|tar|whl|gz|zip|gem)$|[$`\\]/.test(text)) return null
  let clean = text
  if (eco === 'npm') clean = text.replace(/^(?:@[^/@]+\/)?[^/@]+@npm:/, '')
  if (eco === 'pypi') clean = text.split(';')[0].trim()
  const m = (NAMES[eco] ?? /^([\w.~-]+)(?:@(.+))?$/).exec(clean)
  if (!m || (eco === 'go' && !m[1].split('/')[0].includes('.'))) return null
  const version = (m[2] ?? m[3] ?? '').trim()
  if (!version || version === 'latest' || version === '*') return [m[1], null]
  if (!isVersion(eco, version)) return null
  return [m[1], eco === 'crates.io' && /^\d/.test(version) ? '^' + version : version] // cargo add foo@1.2.3 is a requirement
}

/** The option of a prefix that takes a value, and that value when the same word has it: -uroot, -iC, --chdir=app; [] for an option without one. */
function prefixOption(word, valued) {
  if (word.startsWith('--')) {
    const eq = word.indexOf('=')
    const name = eq < 0 ? word : word.slice(0, eq)
    return valued.has(name) ? [name, eq < 0 ? undefined : word.slice(eq + 1)] : []
  }
  for (let i = 1; i < word.length; i++) if (valued.has('-' + word[i])) return ['-' + word[i], word.slice(i + 1) || undefined]
  return []
}

/** Read the option of a prefix at `i`; the index after it and its value. */
function stepOption(words, i, read) {
  const base = read.names.at(-1) ?? ''
  const replaced = base === 'xargs' ? /^(?:-i|--replace=?)([^]*)$/.exec(words[i]) : null
  if (replaced) {
    read.replace = replaced[1] || '{}'
    return i + 1
  }
  let [option, value] = prefixOption(words[i], PREFIX_VALUED.get(base) ?? NONE)
  if (option === undefined) return i + 1
  if (value === undefined) value = words[++i] ?? ''
  if (PREFIX_FOLDERS.get(base)?.has(option)) read.folders.push(value)
  if (option === '-I') read.replace = value
  if (option === '-S' || option === '--split-string') read.split = value.split(/\s+/).filter(Boolean)
  return i + 1
}

/** Read the word at `i` when it stands before a command; the index after it, or `i` when it is the command. */
function stepPrefix(words, i, read) {
  const tool = toolName(words[i])
  const block = BLOCKS.has(tool) ? [i + 1, i + 2, i + 3].find(k => words[k]?.startsWith('{')) : undefined
  if (block !== undefined) {
    read.names.push('{')
    return words[block] === '{' ? block + 1 : block
  }
  if (PREFIXES.has(tool)) {
    read.names.push(tool)
    return i + 1
  }
  if (words[i].startsWith('-')) return stepOption(words, i, read)
  return /^[A-Za-z_]\w*\+?=/.test(words[i]) ? i + 1 : i
}

/**
 * What stands before a command, such as `then`, `{`, `sudo -u root`, `env -C app FOO=1` or `timeout 60`. All that looks at a
 * command reads it here, so that an install and a change of the folder are seen behind the same words.
 *
 * @param {string[]} raw - The words of a command.
 * @returns {{ words: string[], folders: string[], names: string[] }} The command itself, the folders it starts in, and the
 *   prefixes, in order.
 */
function readPrefixes(raw) {
  const read = { words: [], folders: [], names: [], replace: '', split: null }
  let words = raw
  let splits = 0
  let i = 0
  while (i < words.length) {
    if (toolName(words[i]) === 'command' && /^-[vV]$/.test(words[i + 1] ?? '')) return read // only looks a command up
    const next = stepPrefix(words, i, read)
    if (next === i) break
    i = next
    if (read.split?.length && splits < MAX_DEPTH) { // env -S "npx x"
      words = [...read.split, ...words.slice(i)]
      read.split = null
      i = 0
      splits++
    }
    if (read.names.at(-1) === 'timeout' && /^[\d$]/.test(words[i] ?? '')) i++ // its duration
  }
  read.words = words.slice(i)
  if (/^\{[A-Za-z]/.test(read.words[0] ?? '')) read.words[0] = read.words[0].slice(1) // {cd app} in PowerShell
  if (read.replace) read.words = read.words.map(word => word.split(read.replace).join('$_')) // xargs -I {}: a value the hook does not know
  return read
}

/** `python -m pip ...` as `pip ...`, `pip3.12` as `pip`, `pn` as `pnpm`: [tool, args]. */
function toolOf(words) {
  let tool = toolName(words[0] ?? '')
  let args = words.slice(1)
  const at = args.indexOf('-m')
  if (/^(?:python[\d.]*|py)$/.test(tool) && at >= 0 && ['pip', 'pipx', 'uv'].includes(args[at + 1])) {
    tool = args[at + 1]
    args = args.slice(at + 2)
  }
  if (/^pip[\d.]*$/.test(tool)) tool = 'pip'
  return [tool === 'pn' ? 'pnpm' : tool, args]
}

/** The index of the first word from `i` that is no option of conda; --cwd adds to `folders`. */
function afterOptions(args, i, valued, folders) {
  while (i < args.length && args[i].startsWith('-')) {
    if (args[i] === '--') return i + 1
    if (args[i] === '--cwd') folders.push(args[i + 1] ?? '')
    else if (args[i].startsWith('--cwd=')) folders.push(args[i].slice(6))
    i += valued.has(args[i]) ? 2 : 1
  }
  return i
}

/** The command inside `conda run`, `mamba run` or `micromamba run`, and the folders it starts in; null when it is none. */
function insideConda(tool, args) {
  if (!Object.hasOwn(RUNNER_VALUED, tool)) return null
  const folders = []
  const i = afterOptions(args, 0, RUNNER_VALUED[tool], folders)
  return args[i] === 'run' ? { words: args.slice(afterOptions(args, i + 1, RUNNER_VALUED[tool], folders)), folders } : null
}

const SHELLS = setOf('sh bash zsh dash ash ksh fish')
const STDIN = setOf('- /dev/stdin /dev/fd/0 /proc/self/fd/0')
const SHELL_VALUED = /^(?:[-+][a-z]*o|--rcfile|--init-file)$/i // bash -euo pipefail
const PWSH_FOLDER = /^-(?:WorkingDirectory|wd)$/i
const PWSH_VALUED = /^-(?:ExecutionPolicy|ep|ex|InputFormat|OutputFormat|WindowStyle|WorkingDirectory|wd|Version)$/i

/** The script a shell, cmd or eval is given; '' for none (bash x.sh), null when the tool starts no script. */
function nestedScript(tool, args) {
  if (['eval', 'iex', 'invoke-expression'].includes(tool)) return args.join(' ')
  if (tool === 'cmd') {
    const at = args.findIndex(a => /^\/[ck]$/i.test(a))
    return at < 0 ? '' : args.slice(at + 1).join(' ')
  }
  const powershell = tool === 'pwsh' || tool === 'powershell'
  if (!powershell && !SHELLS.has(tool)) return null
  const flag = powershell ? /^-(?:c|command)$/i : /^-\w*c$/
  const at = args.findIndex((a, i) => i < args.length - 1 && flag.test(a))
  return at < 0 ? '' : args[at + 1]
}

/** What an argument of a shell or a program is: input, script, valued (the next word is its value) or option. */
function argumentKind(tool, arg, program) {
  const shell = SHELLS.has(tool)
  if (STDIN.has(arg) || (shell && /^-[a-z]*s[a-z]*$/.test(arg))) return 'input'
  if ((shell && /^-\w*c$/.test(arg)) || (program && /^(?:-[cemr]|--eval)$/.test(arg))) return 'script'
  if (!program && (shell ? SHELL_VALUED : PWSH_VALUED).test(arg)) return 'valued'
  return (tool === 'cmd' ? /^\/[^ck]$/i : /^[-+]./s).test(arg) ? 'option' : 'script'
}

/** What a tool runs its script as: 'shell', 'program' (python, node, ...), or '' when it runs none. */
function runsScripts(tool) {
  if (/^(?:python[\d.]*|py|node|bun|deno|perl|ruby|php)$/.test(tool)) return 'program'
  return SHELLS.has(tool) || ['pwsh', 'powershell', 'cmd'].includes(tool) ? 'shell' : ''
}

/** What runs the text a command reads from its input: 'shell', 'program', or '' when it is data. */
function runsInput(words) {
  const inner = readPrefixes(words).words
  if (!inner.length) return ''
  const [tool, args] = toolOf(inner)
  if (tool === 'source' || tool === '.') return STDIN.has(args[0]) ? 'shell' : ''
  const kind = runsScripts(tool)
  return kind && scriptOf(tool, args, kind === 'program') ? '' : kind
}

/** The word that names the script a shell or a program is given; '' when it reads one from its input. */
function scriptOf(tool, args, program) {
  for (let i = 0; i < args.length; i++) {
    const is = argumentKind(tool, args[i], program)
    if (is === 'input') return ''
    if (is === 'script') return args[i]
    if (is === 'valued') i++
  }
  return ''
}

/**
 * What runs the input of each command, itself or behind its pipe: cat <<EOF | bash. `output`: what runs the text these
 * commands write: 'shell' in eval "$(cat <<EOF ...)", otherwise ''.
 */
function inputRunners(list, output) {
  const runs = list.map(() => '')
  for (let k = list.length - 1; k >= 0; k--) {
    const { words, after, files } = list[k]
    const writes = words.length && toolName(words[0]) === 'cat' && !files.length ? output : ''
    runs[k] = runsInput(words) || (after === '|' || !words.length ? runs[k + 1] ?? '' : writes)
  }
  return runs
}

/** The files that get the input of command `k`: of its redirection, of tee, and of the next commands behind its pipe. */
function writtenFiles(list, k) {
  const out = []
  for (const { words, after, files } of list.slice(k, k + 10)) {
    const rest = readPrefixes(words).words
    out.push(...files)
    if (rest.length && toolName(rest[0]) === 'tee') for (const word of rest.slice(1)) if (!word.startsWith('-')) out.push(word)
    if (after !== '|') break
  }
  return out
}

function isFile(path) {
  try { return statSync(path).isFile() } catch { return false }
}

function isDirectory(path) {
  try { return statSync(path).isDirectory() } catch { return false }
}

/** `dir` and its parents, up to the repository root (the folder with .git). */
function ancestors(dir) {
  const out = []
  for (let d = dir; d; d = dirname(d)) {
    out.push(d)
    if (existsSync(join(d, '.git')) || dirname(d) === d) break
  }
  return out
}

/** The path a command names, seen from `dir`, also when nothing is there yet; null when it is not known (a variable). */
function pathFrom(dir, target) {
  if (target === undefined || /^~(?:[\\/]|$)/.test(target)) return pathFrom(dir, join(homedir(), (target ?? '').slice(1)))
  if (/[$`*?{}[%]|^[-~]|\\$/.test(target) || (!dir && !isAbsolute(target))) return null
  return resolve(dir ?? '/', target)
}

/** The folder a command names, seen from `dir`; null when it is not known or not there yet. */
function folder(dir, target) {
  const path = pathFrom(dir, target)
  return path && isDirectory(path) ? path : null
}

/** Remember a folder whose settings count for this command, so that its private names stay here. */
function useFolder(out, target) {
  if (out.near === null) return null
  const path = pathFrom(out.near, target)
  if (path === null || path.length > MAX_PATH || out.folders.size > MAX_FOLDERS) {
    out.sure = false
    return null
  }
  for (const near of [out.near, out.start]) out.folders.add(pathFrom(near, target))
  return path
}

/** The folder of a command that a prefix or an option starts in these folders, one after the other: env -C app. */
function enter(out, targets, dir) {
  for (const target of targets) {
    out.near = useFolder(out, target) ?? out.near
    dir = folder(dir, target)
  }
  return dir
}

const CHANGES = setOf('cd chdir pushd set-location sl push-location')

/** The folder that cd and the like name: undefined for the home folder, '$' when the hook cannot tell. */
function newFolder(words, after) {
  const plain = words.slice(1).filter(w => !/^-./.test(w))
  if (plain.length > 1 && plain[0].toLowerCase() === '/d') plain.shift() // cmd
  if (!plain.length) return after === '(' || toolName(words[0]).startsWith('push') ? '$' : undefined
  return plain[0].startsWith('+') ? '$' : plain[0]
}

/** The folder after a command without its prefixes: another one after cd; null when it is not known. */
function folderAfter(words, after, dir, out) {
  const tool = words.length ? toolName(words[0]) : ''
  const { lost } = out
  out.lost = false
  if (lost || tool === 'popd' || tool === 'pop-location') return null
  if (!CHANGES.has(tool)) return dir
  let target = newFolder(words, after)
  if (target === '-' && out.folders.size < 2) target = '$' // a folder of an earlier command line
  if (target !== '-') out.near = useFolder(out, target) ?? out.near // otherwise cd - goes back to a folder that is already kept
  if (after === '|' || after === '&') return dir
  return after === '||' ? null : folder(dir, target)
}

/** Whether the runner finds `name` in node_modules/.bin of `dir` or a parent, and so downloads nothing. */
function isLocalProgram(name, dir) {
  if (!dir || !/^[\w.-]+$/.test(name) || /^\.+$/.test(name)) return false
  return ancestors(dir).some(d => ['', '.cmd', '.exe'].some(end => isFile(join(d, 'node_modules', '.bin', name + end))))
}

/** Whether an argument that names no package is a path or an archive on this machine. */
function isLocalPath(eco, text, dir) {
  if (/^(?:\.|~[\\/]|~$|[\\/]|[A-Za-z]:[\\/]|file:)/.test(text)) return true
  if ((eco === 'npm' ? /^[^\\/:$`]+\.(?:tgz|tar\.gz)$/ : /^[^\\/:$`]+\.(?:whl|zip|tar\.gz|gem)$/).test(text)) return true
  return eco === 'pypi' && Boolean(text && dir) && existsSync(join(dir, text))
}

function unreadable(out, label) {
  out.notes.add(`${label} not checked: the hook cannot read every package of this command (a variable, a git repository, a URL or an option it does not know); `
    + 'check them with check_packages first')
}

/**
 * Keep one package argument; one that names neither a package nor a local path gives a note. `at`: the label and
 * ecosystem of the command, its folder and options, a version for all packages, and the name as the command writes it.
 */
function addTarget(out, text, { label, eco, dir, options, version = null, written }) {
  const got = spec(eco, text)
  if (!got) {
    const names = eco === 'npm' || eco === 'pypi' || text.length > MAX_WORD || /[$`@:=]/.test(text) || (eco !== 'go' && text.includes('/'))
    if (names && !isLocalPath(eco, text, dir)) unreadable(out, label)
    return
  }
  let wanted = got[1]
  if (!wanted && version && isVersion(eco, version)) wanted = version
  else if (!wanted && version) unreadable(out, label)
  out.packages.push(wanted ? { ecosystem: eco, name: got[0], version: wanted } : { ecosystem: eco, name: got[0] })
  out.uses.push({ label, options, written: written && spec(eco, written)?.[0] })
}

/** The packages of a list in one option: a,b. A comma in brackets or before a sign, as in a[b,c]>=1,<2, belongs to the name. */
function splitNames(value) {
  const names = []
  let inside = false
  for (const part of value.split(',')) {
    if (names.length && (inside || !/^\s*[A-Za-z0-9$]/.test(part))) names[names.length - 1].push(part)
    else names.push([part])
    if (/[[\]]/.test(part)) inside = part.lastIndexOf('[') > part.lastIndexOf(']')
  }
  return names.map(parts => parts.join(',').trim())
}

function addFile(out, file, { label, dir, options }) {
  if (!file || /[$`]|:\/\//.test(file)) unreadable(out, label)
  else out.manifests.push({ label, dir, file, options })
}

/** Whether a word is an option; - alone is a word. */
const isOption = word => word.length > 1 && word.startsWith('-')

/** Letters behind one dash, -qr FILE or -wX: what `readOption` returns, or null when one is not known. */
function readLetters(rules, letters, next) {
  for (let i = 0; i < letters.length; i++) {
    const key = letters[i]
    const isValue = rules.values.has(key)
    if (!isValue && !rules.switches.has(key)) return null
    if (!isValue && i < letters.length - 1) continue
    const read = { key, keys: [...letters.slice(0, i + 1)], known: true, skips: false, missed: false }
    if (isValue) {
      if (i === letters.length - 1) return { ...read, value: next, used: 1 }
      return rules.attached ? { ...read, value: letters.slice(i + 1).replace(/^=/, ''), used: 0 } : null
    }
    return { ...read, used: 0 }
  }
  return null
}

/** Whether `key` is an option without a value, also as --no-x. */
function isSwitch(rules, key) {
  const bare = key.replace(/^no-/, '')
  return rules.switches.has(key) || rules.switches.has(bare) || Boolean(rules.nopt && bare !== key && rules.values.has(bare))
}

/** One option of the tables: what `readOption` returns; null when it is not known. */
function knownOption(rules, arg, next) {
  const eq = arg.indexOf('=')
  const key = (eq < 0 ? arg : arg.slice(0, eq)).replace(/^-+/, '')
  const letters = !arg.startsWith('--')
  const read = { key, keys: [key], used: 0, known: true, skips: false, missed: false }
  if (letters && rules.attached) return readLetters(rules, arg.slice(1), next)
  if (rules.values.has(key) || ((rules.nopt || rules.npmrc) && /^(?:\/\/|@[^:]+:)/.test(key))) {
    return eq < 0 ? { ...read, value: next, used: 1 } : { ...read, value: arg.slice(eq + 1) }
  }
  if (isSwitch(rules, key) || (eq >= 0 && key.startsWith('config.'))) return read
  return letters ? readLetters(rules, arg.slice(1), next) : null
}

/**
 * One option: its name without dashes, its value and how many more words it took. Of an option that is not known, the
 * next word can be its value: skips, it must not be sent; missed, or it can be a package.
 */
function readOption(rules, arg, next) {
  const read = knownOption(rules, arg, next)
  const alone = !arg.includes('=') && next !== undefined
  if (!read) {
    const key = arg.split('=')[0].replace(/^-+/, '')
    const skips = alone && !isOption(next)
    return { key, keys: [key], used: 0, known: false, skips, missed: skips }
  }
  if (!alone) return read
  // Another option in the place of the value: some tools take it as the value, others do not.
  if (read.used && !rules.dashes && isOption(next) && !/^-\d|\s/.test(next)) return { ...read, value: undefined, used: 0, missed: true }
  const words = read.key === 'color' ? /^(?:true|false|null|always|auto|never)$/ : /^(?:true|false|null)$/
  return rules.nopt && !read.used && words.test(next) ? { ...read, used: 1 } : read
}

/** Add an option to what is read of a command. */
function keepOption(read, option) {
  for (const key of option.keys) read.keys.add(key)
  if (option.value !== undefined) read.options.push([option.key, option.value])
}

/**
 * The arguments of a command: its options with a value, its words, and whether an option that is not known hides one.
 * `before`: what `verbOf` read before the verb.
 */
function readArguments(rules, args, before = { options: [], keys: [], missed: false }) {
  const read = { options: [...before.options], plain: [], rest: [], keys: new Set(before.keys), unknown: false, missed: before.missed }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    const hidden = rules.single && read.missed // the one word of a runner can be the value of an option
    if (arg === '--') {
      read.rest = args.slice(i + 1)
      if (!hidden && !rules.ends) read.plain = read.plain.concat(rules.single ? read.rest : wordsAfterDashes(read))
      break
    }
    if (!isOption(arg)) {
      if (!hidden) read.plain.push(arg)
      if (!rules.first) continue
      read.rest = args.slice(i)
      break
    }
    const option = readOption(rules, arg, args[i + 1])
    i += option.used + (option.skips ? 1 : 0)
    keepOption(read, option)
    if (rules.single && read.plain.length) continue // the package is already named
    read.unknown ||= !option.known
    read.missed ||= option.missed
    if (option.missed && rules.first) break
  }
  return read
}

/** The words after --. There an option is a mistake, and the word behind it can be its value: it is not sent. */
function wordsAfterDashes(read) {
  const words = read.rest.filter((word, i, all) => !isOption(word) && !(i && isOption(all[i - 1]) && !all[i - 1].includes('=')))
  read.missed ||= words.length < read.rest.length
  return words
}

/** The values of the options `names`. */
const valuesOf = (read, names) => read.options.filter(([key]) => names?.has(key)).map(([, value]) => value)

/** Whether a word is a command of the tool, and so not the value of an option before it. */
function isVerb(tool, word) {
  return GROUPS.has(word) || Boolean(MANAGERS[tool]?.[1].has(word) || NAMELESS[tool]?.[0].has(word) || VERBS[tool]?.has(word))
}

/** The command of a tool: `uv --quiet pip install x` has the group pip, the verb install, --quiet before and x after it. */
function verbOf(tool, args) {
  const found = { group: '', verb: '', before: [], options: [], keys: new Set(), rest: [], unknown: false, missed: false }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (isOption(arg)) {
      if (arg === '--') continue
      const option = readOption(optionsOf(tool, found.group), arg, args[i + 1])
      if (option.known) found.before.push(...args.slice(i, i + 1 + option.used))
      keepOption(found, option)
      found.unknown ||= !option.known
      found.missed ||= option.missed
      i += option.used + (option.skips && !isVerb(tool, args[i + 1]) ? 1 : 0)
    } else if (!found.group && GROUPS.has(arg)) {
      found.group = arg
      if (arg === 'workspace') i++ // its name
    } else if (tool !== 'cargo' || !arg.startsWith('+')) { // +nightly
      found.verb = arg
      found.rest = args.slice(i + 1)
      break
    }
  }
  return found
}

function optionsOf(tool, group) {
  return tool === 'uv' && group === 'pip' ? OPTIONS['uv pip'] : OPTIONS[tool]
}

/** The runner a command starts, or null: `npm --yes exec x` is npm exec with the arguments --yes x. */
function runnerOf(tool, args, found) {
  if (DIRECT.has(tool)) return { kind: DIRECT.get(tool), args, unknown: false, missed: false }
  if (!found || !Object.hasOwn(VERBS, tool)) return null
  let kind = found.group === '' || found.group === 'workspace' ? VERBS[tool].get(found.verb) : null
  if (tool === 'uv' && found.group === 'tool' && found.verb === 'run') kind = 'uvx'
  return kind ? { kind, args: [...found.before, ...found.rest], unknown: found.unknown, missed: found.missed } : null
}
/** The package of `npm create <text>`: create-x, @scope/create or @scope/create-x, with the version kept. */
function createName(text, keepsPrefix) {
  if (/^(?:$|[./~])/.test(text)) return text
  const at = text.indexOf('@', 1)
  const name = at < 0 ? text : text.slice(0, at)
  const version = at < 0 ? '' : text.slice(at)
  const slash = name.startsWith('@') ? name.indexOf('/') : -1
  if (name.startsWith('@') && slash < 0) return `${name}/create${version}`
  const base = name.slice(slash + 1)
  return `${name.slice(0, slash + 1)}${keepsPrefix && base.startsWith('create-') ? '' : 'create-'}${base}${version}`
}

/** Whether a runner starts its first word without a download. */
function runsLocally(kind, read, dir) {
  const name = read.plain[0]
  if (['npx', 'npm exec', 'bunx'].includes(kind)) return isLocalProgram(name, dir)
  if (kind === 'uvx') return /^python(?:w|\d+(?:\.\d+)*t?)?(?:@[\w.+-]*)?$/.test(name) // the interpreter
  if (kind !== 'pipx run') return false
  return read.keys.has('path') || read.keys.has('pypackages') || Boolean(name && dir && isFile(resolve(dir, name)))
}

/** Collect what a runner downloads; the command inside `uv run` and the folders it starts in, otherwise null. */
function inspectRunner({ kind, args, unknown, missed }, dir, depth, out) {
  const rules = RUNNERS[kind]
  const read = readArguments(rules, args)
  if (read.missed || missed || ((read.unknown || unknown) && kind !== 'uv run')) unreadable(out, kind)
  const from = valuesOf(read, rules.from)
  const added = valuesOf(read, rules.with).flatMap(splitNames)
  const at = { label: kind, eco: rules.eco, dir, options: read.options }
  useSettings(out, read, RUNNER_FOLDERS[rules.eco], rules.eco)
  for (const file of valuesOf(read, REQUIREMENTS).flatMap(v => v.split(','))) addFile(out, file, at)
  for (const text of [...added, ...from]) addTarget(out, text, at)
  if (kind === 'uv run') return { words: read.rest, folders: valuesOf(read, DIRECTORY) }
  const call = rules.eco === 'npm' && rules.values.has('call') ? valuesOf(read, CALL).at(-1) : undefined
  if (call !== undefined) inspectScript(call, dir, depth + 1, out)
  if (from.length || call !== undefined || !read.plain.length) return null
  const here = ['prefix', 'C', 'cwd'].some(k => read.keys.has(k)) ? null : dir
  if (runsLocally(kind, read, here)) return null
  const written = read.plain[0]
  let text = written
  if (rules.create) text = createName(text, kind === 'pnpm create')
  else if (kind === 'bunx') text = text.replace(/^tsc(?=@|$)/, 'typescript') // what bunx installs for it
  addTarget(out, text, { ...at, dir: here, written })
  return null
}

/** Remember the folders and settings files that the options of a command name. */
function useSettings(out, read, folders, eco) {
  for (const target of valuesOf(read, folders)) useFolder(out, target)
  const named = { npm: [['userconfig', readNpmrc], ['globalconfig', readNpmrc]], pypi: [['config-file', readToml]] }[eco] ?? []
  for (const [key, reader] of named) for (const file of valuesOf(read, new Set([key]))) out.files.push([eco, file, reader])
}

/** The package arguments after the verb of an install command. */
function installNames(tool, group, plain) {
  if (tool === 'dotnet') {
    if (group === 'package') return plain // dotnet package add
    return plain.includes('package') ? plain.slice(plain.indexOf('package') + 1) : [] // dotnet add reference
  }
  if (tool !== 'composer') return plain
  return plain.flatMap((a, i) => {
    if (!a.includes('/')) return []
    const next = plain[i + 1] || 'x'
    return [/^[\^~<>=*\d]/.test(next) ? `${a}:${next}` : a]
  })
}

/** The files an install without a package name reads, the best first; null when it is no such command. */
function namelessFiles(tool, verb) {
  if (!Object.hasOwn(NAMELESS, tool)) return null
  const [verbs, files] = NAMELESS[tool]
  if (verbs.has(verb)) return files
  return MANAGERS[tool][0] === 'npm' && UPDATES.has(verb) ? files.slice(-1) : null
}

/** Whether a command only shows help or a version. */
function onlyShows(tool, rules, read) {
  const shown = ['help', 'h', 'version', ...(tool === 'yarn' ? ['v'] : [])]
  return shown.some(k => read.keys.has(k) && !rules.values.has(k))
}

/** Collect an install without a package name, by the file it reads; whether it is one. */
function inspectNameless(tool, found, here, label, options, out) {
  const files = found.group && found.group !== 'workspace' ? null : namelessFiles(tool, found.verb)
  if (!files) return false
  const file = here ? files.find(f => isFile(join(here, f))) : null
  if (file || !here) out.manifests.push({ label, dir: here, file: file ?? null, options })
  return true
}

/** Collect the packages and requirement files an install names; how many it named. */
function inspectNamed(tool, group, read, plain, here, label, out) {
  const rules = optionsOf(tool, group)
  const files = valuesOf(read, rules.files)
  const names = [...valuesOf(read, rules.names).flatMap(splitNames), ...installNames(tool, group, plain)]
  const at = { label, eco: MANAGERS[tool][0], dir: here, options: read.options, version: valuesOf(read, rules.version).at(-1) ?? null }
  for (const file of files) addFile(out, file, at)
  for (const text of names) addTarget(out, text, at)
  if (valuesOf(read, EDITABLE).some(v => /:\/\/|[$`]/.test(v))) unreadable(out, label)
  return files.length + plain.length
}

/** Collect what an install command installs; whether it was one. */
function inspectInstall(tool, found, dir, out) {
  const { group, verb } = found
  const rules = optionsOf(tool, group)
  const read = readArguments(rules, found.rest, found)
  const plain = read.plain.filter(Boolean)
  const label = [tool, group === 'pip' ? group : '', verb].filter(Boolean).join(' ')
  const folders = valuesOf(read, rules.folders)
  const here = folders.length ? folder(dir, folders.at(-1)) : dir
  const installs = MANAGERS[tool][1].has(verb)
  useSettings(out, read, rules.folders, MANAGERS[tool][0])
  let named = plain.length
  if (installs) named = inspectNamed(tool, group, read, plain, here, label, out)
  else if (label === 'uv pip sync') for (const file of plain) addFile(out, file, { label, dir: here, options: read.options })
  if ((installs || label === 'uv pip sync') && read.missed) {
    unreadable(out, label)
    named++
  }
  if (onlyShows(tool, rules, read)) return false
  const nameless = !named && inspectNameless(tool, found, here, label, read.options, out)
  return installs || nameless
}

/** The last part of a path. */
const fileName = file => file.replace(/\\/g, '/').replace(/\/+$/, '').split('/').at(-1)

/** Whether a name means the file that a heredoc wrote; null when the hook cannot tell. */
function isSameFile(file, dir, doc) {
  const path = pathFrom(dir, file)
  if (path && doc.path) return path === doc.path
  return dir === doc.dir && normalize(file) === normalize(doc.file) ? true : null
}

/** The file with the script that a command starts, and what runs it: 'shell', 'program', or '' when the file says it. */
function startedFile(words) {
  const [tool, args] = toolOf(words)
  if (tool === 'source' || tool === '.') return [args[0] ?? '', 'shell']
  const kind = runsScripts(tool)
  if (!kind) return [words[0], '']
  const file = scriptOf(tool, args, kind === 'program')
  if (!file || /^-|^\/c$/i.test(file)) return ['', kind]
  const onlyReads = SHELLS.has(tool) && args.slice(0, args.indexOf(file)).some(arg => /^-[a-z]*n[a-z]*$/.test(arg)) // bash -n
  return [onlyReads ? '' : file, kind]
}

/** What runs a file that is started by its name: 'shell' or 'program', from its first line or its ending. */
function scriptKind(file, text) {
  const shebang = /^#!.*/.exec(text)?.[0]
  if (shebang) return /sh\b/.test(shebang) ? 'shell' : 'program'
  return /\.(?:py|[cm]?[jt]sx?|rb|pl|php)$/i.test(file) ? 'program' : 'shell'
}

const STARTS_COMMANDS = /subprocess|popen|\b(?:system|exec\w*|spawn\w*)\s*\(|\$`|\bqx\b|%x/i // in Python, Node.js, Ruby, Perl or PHP

/** Read the script file a command starts, when a heredoc of the same command line wrote it. */
function inspectStarted(words, dir, depth, out) {
  const [file, runs] = startedFile(words)
  for (const doc of out.written.get(fileName(file)) ?? []) {
    inTime()
    const same = isSameFile(file, dir, doc)
    const place = `${dir}\0${out.near}`
    if (same === false || doc.read.has(place)) continue
    doc.read.add(place)
    const kind = runs || scriptKind(file, doc.text)
    if (same && kind === 'shell') {
      const moved = inspectScript(doc.text, dir, depth + 1, out)
      if (moved && ['source', '.'].includes(toolName(words[0]))) out.lost = true
    } else if (INSTALL_TEXT.test(doc.text + ' ') && (kind === 'shell' || STARTS_COMMANDS.test(doc.text))) out.notes.add(NOT_READ)
  }
}

/** Collect what the script inside bash -c, cmd /c, pwsh -Command or eval installs or runs. */
function inspectNested(tool, args, script, dir, depth, out) {
  const folders = tool === 'pwsh' || tool === 'powershell' ? args.slice(1).filter((_, i) => PWSH_FOLDER.test(args[i])) : []
  const moved = inspectScript(script, enter(out, folders, dir), depth + 1, out)
  out.lost = moved && ['eval', 'iex', 'invoke-expression'].includes(tool) // they run in this shell
}

/** Collect what a command without prefixes installs or runs; its name when it does, otherwise ''. */
function inspectWords(words, dir, depth, out) {
  if (!words.length) return ''
  if (depth > MAX_DEPTH) {
    if (INSTALL_TEXT.test(words.join(' ') + ' ')) out.notes.add(NOT_READ)
    return ''
  }
  if (out.written.size) inspectStarted(words, dir, depth, out)
  const [tool, args] = toolOf(words)
  const script = nestedScript(tool, args)
  if (script !== null) {
    inspectNested(tool, args, script, dir, depth, out)
    return ''
  }
  const found = Object.hasOwn(OPTIONS, tool) ? verbOf(tool, args) : null
  const run = runnerOf(tool, args, found)
  const inside = run ? inspectRunner(run, dir, depth, out) : insideConda(tool, args)
  if (inside) {
    const read = readPrefixes(inside.words)
    return inspectWords(read.words, enter(out, [...inside.folders, ...read.folders], dir), depth + 1, out)
  }
  if (run) return run.kind
  return found && inspectInstall(tool, found, dir, out) ? tool : ''
}

/** Collect what one simple command installs or runs. `read`: what `readPrefixes` returns for it. */
function inspectCommand(raw, read, dir, depth, out) {
  const { near } = out
  const label = inspectWords(read.words, enter(out, read.folders, dir), depth, out)
  out.near = near
  if (label && read.names.includes('xargs')) unreadable(out, `xargs ${label}`)
  for (const [name, value] of variablesIn(raw)) {
    if (!/^(?:home|userprofile)$/i.test(name)) {
      out.vars.push([name, value])
      continue
    }
    out.homes.push(pathFrom(near, knownStart(value)))
    out.sure &&= out.homes.at(-1) !== null
  }
}

const VARIABLE = /^(?:\$env:)?((?:p?npm_config_|yarn_|bun_config_|pip_|uv_)[^\s=+]+|GOPRIVATE|GONOSUMDB|GONOPROXY|GOENV|HOME|USERPROFILE)(?:\+?=([^]*))?$/i

/** The variables a command sets that name private packages or registries. They count for all of the command line. */
function variablesIn(words) {
  const list = /^\$env:/i.test(words[0]) ? [words.join('')] : words // $env:GOPRIVATE = 'x'
  const spaced = /^setx?$/i.test(words[0]) // set -x NAME value
  return list.flatMap((word, i) => {
    const m = VARIABLE.exec(word)
    const value = m?.[2] ?? (m && spaced ? words[i + 1] : undefined)
    return value === undefined ? [] : [[m[1], value]]
  })
}

/** Collect what the heredocs of command `k` run: all of it in a shell, otherwise only the substitutions of the shell. */
function inspectHeredocs(list, k, runs, dir, depth, out) {
  if (!runs) keepWritten(list, k, dir, out)
  for (const { text, expands } of list[k].docs) {
    if (runs === 'shell') {
      inspectScript(text, dir, depth + 1, out)
      continue
    }
    const scripts = expands ? scriptsIn(text) : []
    if ((runs === 'program' || !scripts) && INSTALL_TEXT.test(text + ' ')) out.notes.add(NOT_READ)
    for (const script of scripts ?? []) inspectScript(script, dir, depth + 1, out)
  }
}

/** Keep the heredocs of command `k` that go to a file, because a later command can start that file. */
function keepWritten(list, k, dir, out) {
  for (const file of writtenFiles(list, k)) {
    const name = fileName(file)
    if (!out.written.has(name)) out.written.set(name, [])
    for (const { text } of list[k].docs) out.written.get(name).push({ file, dir, path: pathFrom(dir, file), text, read: new Set() })
  }
}

const NOT_READ = 'not checked: the hook cannot read this command, and it seems to install or run a package; check it with check_packages first'

/** Open a block or a subshell that ends with `end`. */
function openBlock(state, end, out) {
  state.frames.push([end, state.here, out.near])
  state.open.set(end, (state.open.get(end) ?? 0) + 1)
}

/** Close the block that ends with `end`. The folder is not known after it when a command inside changed it. */
function leaveBlock(state, end, out) {
  if (!state.open.get(end)) return
  let frame
  do {
    frame = state.frames.pop()
    state.open.set(frame[0], state.open.get(frame[0]) - 1)
  } while (frame[0] !== end)
  if (end === ')') [, state.here, out.near] = frame
  else if (state.here !== frame[1]) state.here = null
}

/** Start the next branch of the innermost block when it ends with `end`: the folder counts only when no branch changed it. */
function nextBranch(state, end) {
  const frame = state.frames.at(-1)
  if (frame?.[0] !== end) return false
  if (state.here !== frame[1]) state.here = null
  return true
}

/** Follow if, for, case, { and their ends: what one branch does to the folder need not count for the next one. */
function followBlocks(state, names, out) {
  for (const name of names) {
    if (BLOCK_ENDS.has(name)) openBlock(state, BLOCK_ENDS.get(name), out)
    else if (name === 'else' || name === 'elif') nextBranch(state, 'fi')
    else leaveBlock(state, name, out)
  }
}

/** Follow a subshell, which gives its folder back, and the ) after a pattern of case. */
function followParenthesis(state, after, out) {
  if (after === '(') openBlock(state, ')', out)
  else if (after === ')' && !nextBranch(state, 'esac')) leaveBlock(state, ')', out)
}

const BLOCK_WORDS = setOf('for select case fi done esac')

/**
 * Collect what these commands install or run, each in its folder.
 *
 * @returns {[boolean, Set<string>]} Whether one of them changed the folder, and the scripts whose output is run as a command.
 */
function inspectList(list, dir, depth, out, output) {
  const state = { here: dir, frames: [], open: new Map() }
  const commandsRun = new Set()
  const runs = list.some(c => c.docs.length) ? inputRunners(list, output) : []
  let moved = false
  for (const [k, { words, after, docs }] of list.entries()) {
    inTime()
    if (docs.length) inspectHeredocs(list, k, words.length ? runs[k] : 'shell', state.here, depth, out)
    if (!words.length) {
      followParenthesis(state, after, out)
      continue
    }
    const read = readPrefixes(words)
    followBlocks(state, BLOCK_WORDS.has(read.words[0]) ? [...read.names, read.words[0]] : read.names, out)
    inspectCommand(words, read, state.here, depth, out)
    state.here = folderAfter(read.words, after, state.here, out)
    moved ||= state.here !== dir
    if (/^(?:\$\(|`)/.test(read.words[0] ?? '')) commandsRun.add(read.words[0].replace(/^(?:\$\(|`)|[)`]$/g, ''))
  }
  return [moved, commandsRun]
}

/**
 * Collect what the commands of a script install or run, following cd; whether they changed the folder.
 *
 * @param {string} text - The script.
 * @param {string | null} dir - The folder it starts in, null when it is not known.
 * @param {number} depth - How many scripts are around it.
 * @param {Record<string, any>} out - What is found.
 * @param {string} output - What runs the text that the script writes, as `inputRunners` takes it.
 * @returns {boolean} Whether a command of the script changed the folder.
 */
function inspectScript(text, dir, depth, out, output = '') {
  const read = depth <= MAX_DEPTH ? commands(text) : null
  if (!read) {
    if (INSTALL_TEXT.test(text + ' ')) out.notes.add(NOT_READ)
    return false
  }
  const { near } = out
  const [moved, commandsRun] = inspectList(read.list, dir, depth, out, output)
  for (const script of read.scripts) inspectScript(script, moved ? null : dir, depth + 1, out, commandsRun.has(script) ? 'shell' : '')
  out.near = near
  return moved
}

/** Registries that the text itself sets, as `npm config set` or a line for .npmrc does: [name, value] as in .npmrc. */
function settingsInText(text) {
  const scopes = [...text.matchAll(/(@[\w.~-]{1,214}:registry)["']?[ \t=]{1,9}["']?([^\s"']{1,1000})/g)].map(m => [m[1], m[2]])
  const main = [...text.matchAll(/(?:^|[\s"'(.])(registry|npmRegistryServer|(?:extra-)?index-url)["']?[ \t=:]{1,9}["']?([^\s"']{1,1000})/g)]
  return [...scopes, ...main.filter(m => /:\/\/|^\$/.test(m[2])).map(m => [m[1], m[2]])]
}

/**
 * Read a command line: what it installs or runs.
 *
 * @param {string} text - The command line.
 * @param {string | null} dir - The folder it starts in, for settings, local programs and lockfiles; null when not known.
 * @returns {{ packages: { ecosystem: string, name: string, version?: string }[], uses: object[], notes: Set<string>,
 *   manifests: { label: string, dir: string | null, file: string | null, options: string[][] }[], folders: Set<string>,
 *   sure: boolean, vars: string[][], files: any[][], homes: (string | null)[] }} The packages it names and how each is
 *   used, what the hook could not read, the files of installs without a package name, and where the settings of private
 *   names are.
 */
export function inspect(text, dir = null) {
  const out = {
    packages: [], uses: [], notes: new Set(), manifests: [], near: dir, start: dir, folders: new Set(dir ? [dir] : []), sure: true, vars: [], files: [],
    homes: [], lost: false, written: new Map(), // lost: eval changed the folder; written: the heredocs that go to a file
  }
  try {
    for (const [name, value] of settingsInText(text)) {
      out.vars.push([/index-url$/.test(name) ? 'pip_index_url' : name.startsWith('@') ? `npm_config_${name}` : 'npm_config_registry', value])
    }
    inspectScript(text, dir, 0, out)
  } catch (error) {
    if (!(error instanceof TimeLimit)) throw error
    out.notes.add('not checked: the hook had no time to read all of this command; check its packages with check_packages first')
  }
  return out
}

/** Extract package targets named by install and runner commands: [{ ecosystem, name, version? }]. */
export function packages(text, dir = null) {
  return inspect(text, dir).packages
}

/** Auto-detect client hook schema and return [commandOrNull, clientName]. */
export function extractCommand(payload) {
  if (!payload || typeof payload !== 'object') return [null, 'claude']
  const ti = payload.tool_input
  if (ti && typeof ti === 'object') {
    if ('command' in ti) return [typeof ti.command === 'string' ? ti.command : null, 'claude']
    if ('CommandLine' in ti) return [typeof ti.CommandLine === 'string' ? ti.CommandLine : null, 'antigravity']
  }
  const tc = payload.toolCall
  if (tc && typeof tc === 'object' && tc.args && typeof tc.args === 'object' && 'CommandLine' in tc.args) {
    return [typeof tc.args.CommandLine === 'string' ? tc.args.CommandLine : null, 'antigravity']
  }
  if ('toolArgs' in payload) {
    let args = payload.toolArgs
    if (typeof args === 'string') { try { args = JSON.parse(args) } catch { args = null } }
    if (args && typeof args === 'object') {
      const cmd = typeof args.command === 'string' ? args.command : (typeof args.cmd === 'string' ? args.cmd : null)
      if (cmd !== null) return [cmd, 'copilot']
    }
  }
  const info = payload.tool_info
  if (info && typeof info === 'object' && 'command_line' in info) {
    return [typeof info.command_line === 'string' ? info.command_line : null, 'windsurf']
  }
  if (typeof payload.command === 'string') return [payload.command, 'cursor']
  return [null, 'claude']
}

/**
 * The folder the command starts in, as the client names it; the folder of this process when it names none.
 *
 * @param {any} payload - The hook input.
 * @returns {string} The folder.
 */
export function extractFolder(payload) {
  const named = [payload?.cwd, payload?.tool_info?.cwd, payload?.tool_input?.Cwd, payload?.toolCall?.args?.Cwd]
  return named.find(d => typeof d === 'string' && isAbsolute(d)) ?? process.cwd()
}

// The verdicts that stop or ask, the worst first.
const FINDINGS = ['do_not_install', 'does_not_exist', 'use_instead', 'vulnerable']
const DATA_GAP = 'data_gap' // a note of the service on its own data, no verdict
const TOO_NEW = 'too_new' // a note on several young versions, no verdict
const WHY_WAIT = /\. In the \d+ big package attacks[^;]*/ // the reason in the note on a young version: the user needs the room for the warnings

/** Whether a verdict says of a pinned version only that it is under 3 days old: the service's note on it starts with these words. */
const isYoung = v => v?.verdict === 'no_known_problem' && typeof v.age_note === 'string' && v.age_note.startsWith('too new to judge')

/** The order of the notes: what was not checked first, young versions last, because a long message loses its end. */
function byWeight(verdicts) {
  const weight = v => (v.verdict === 'not_checked' ? (v.note ? 0 : 1) : v.verdict === TOO_NEW || (isYoung(v) && !v.warnings?.length) ? 3 : 2)
  return [...verdicts].sort((a, b) => weight(a) - weight(b))
}

/** Format one verdict line (printable ASCII only, capped at 400 chars; 800 for a young version, so its note cuts no other warning). */
export function line(v) {
  if (v.note) return v.note.replace(/[^\x20-\x7e]/g, ' ').slice(0, 400)
  const word = v.verdict === 'use_instead' ? 'vulnerable' : String(v.verdict || '').replace(/_/g, ' ')
  const warnings = (v.warnings || []).slice(0, 2).map(String).join('; ')
  const use = v.use ? `use ${v.use}` : ''
  const said = isYoung(v) ? [v.age_note.replace(WHY_WAIT, ''), use, warnings, v.reason || ''] : [v.reason || '', use, warnings]
  return [`${v.package}: ${word}`, ...said].filter(Boolean).join('; ').replace(/[^\x20-\x7e]/g, ' ').slice(0, isYoung(v) ? 800 : 400)
}

function noteFor(client, note) {
  // Cursor, Antigravity and Copilot have no passive-note field without an explicit allow decision; never auto-approve.
  if (client === 'cursor' || client === 'antigravity' || client === 'copilot') return {}
  if (client === 'windsurf') return { _stdout: note }
  return { systemMessage: note, hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: note } }
}

/** Convert Vordix verdicts into the client's hook response (never approves). */
export function decide(verdicts, client = 'claude') {
  const by = {}
  for (const v of verdicts) (by[v.verdict] ||= []).push(line(v))
  const stop = by.do_not_install || []
  const warn = [...(by.does_not_exist || []), ...(by.use_instead || []), ...(by.vulnerable || [])]
  const rest = byWeight(verdicts)
    .filter(v => !FINDINGS.includes(v.verdict)
      && (v.verdict !== 'no_known_problem' || v.use || isYoung(v) || (v.warnings && v.warnings.length)))
    .map(line)
    .filter((text, i, all) => all.indexOf(text) === i) // a gap is named once, however many requests saw it
  const reason = 'Vordix Security: ' + [...stop, ...warn].join(' | ')
  if (client === 'antigravity') return (stop.length || warn.length) ? { decision: stop.length ? 'deny' : 'ask', reason } : {}
  if (client === 'copilot') return (stop.length || warn.length) ? { permissionDecision: stop.length ? 'deny' : 'ask', permissionDecisionReason: reason } : {}
  if (client === 'windsurf') {
    if (stop.length) return { _exit_code: 2, _stderr: reason }
    const all = [...warn, ...rest]
    return all.length ? { _stdout: ('Vordix Security: ' + all.join(' | ')).slice(0, 1500) } : {}
  }
  if (client === 'cursor') return (stop.length || warn.length) ? { permission: stop.length ? 'deny' : 'ask', user_message: reason, agent_message: reason } : {}
  const out = { hookEventName: 'PreToolUse' }
  if (stop.length || warn.length) {
    out.permissionDecision = stop.length ? 'deny' : 'ask'
    out.permissionDecisionReason = reason
  } else if (rest.length) {
    out.additionalContext = 'Vordix Security, before this install: ' + rest.join(' | ')
  } else {
    return {}
  }
  return { hookSpecificOutput: out, ...(rest.length ? { systemMessage: ('Vordix Security: ' + rest.join(' | ')).slice(0, 1500) } : {}) }
}

async function readBoundedText(resp, maxBytes) {
  if (!resp.body) return (await resp.text()).slice(0, maxBytes)
  const reader = resp.body.getReader()
  const chunks = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      const remain = maxBytes - total
      if (value.byteLength > remain) {
        chunks.push(value.subarray(0, remain))
        total += remain
        await reader.cancel()
        break
      }
      chunks.push(value)
      total += value.byteLength
    }
  } finally {
    reader.releaseLock()
  }
  return Buffer.concat(chunks, total).toString('utf8')
}

/** Seconds a Retry-After header asks for: its number of seconds; 1 when unreadable. */
export function retryAfter(value) {
  const n = Number(value)
  return value === null || value === undefined || value === '' || Number.isNaN(n) ? 1 : Math.max(n, 0)
}

/** The service's sentence on records that are missing or outdated in its own data, as a note next to the verdicts. */
const gapNotes = answer => (typeof answer?.data_gap === 'string' && answer.data_gap ? [{ verdict: DATA_GAP, note: `Vordix's data has a gap: ${answer.data_gap}` }] : [])

/**
 * The verdicts of an answer, one per package. A long answer names packages with the same verdict in a group (`verdict_groups`, `too_new_to_judge`),
 * some by the start they share (`by_prefix`), or gives young versions a short mark and says once what it means. A row with a `count`
 * stands for a group: it stays only when the groups do not name all of its packages.
 */
function verdictsOf(answer) {
  const texts = list => (Array.isArray(list) ? list.filter(text => typeof text === 'string') : [])
  const groups = list => (Array.isArray(list) ? list.filter(group => typeof group?.verdict === 'string' || typeof group?.note === 'string') : [])
  const names = group => [...texts(group.packages), ...Object.entries(group.by_prefix ?? {}).flatMap(([start, rest]) => texts(rest).map(name => start + name))]
  const young = groups(answer.too_new_to_judge)
  const grouped = groups(answer.verdict_groups).filter(group => typeof group.verdict === 'string')
    .flatMap(({ verdict, reason, warnings, ...group }) => names(group).map(name => ({ package: name, verdict, reason, warnings: texts(warnings) })))
  const counted = word => answer.verdicts.reduce((sum, v) => sum + (v?.verdict === word && v.count > 0 ? v.count : 0), 0)
  const isNamed = v => v?.count > 0 && grouped.filter(one => one.verdict === v.verdict).length >= counted(v.verdict)
  const marks = new Map(young.filter(group => group.age_note).map(group => [group.age_note, group.note]))
  return [
    ...answer.verdicts.filter(v => !isNamed(v)).map(v => (marks.has(v?.age_note) ? { ...v, age_note: marks.get(v.age_note) } : v)),
    ...young.flatMap(group => names(group).map(name => ({ package: name, verdict: 'no_known_problem', age_note: group.note }))),
    ...grouped,
  ]
}

/** One request within TIMEOUT_MS: [verdicts, null], [null, error] or, on HTTP 429, [null, null, seconds to wait]. */
async function callOnce(wanted, fetchImpl) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(new Error('no answer within 3 seconds')), TIMEOUT_MS)
  try {
    const resp = await fetchImpl(URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'accept': 'application/json, text/event-stream',
        'user-agent': CLIENT,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'check_packages', arguments: { packages: wanted } } }),
      signal: controller.signal,
    })
    if (resp.status === 429) return [null, null, retryAfter(resp.headers.get('retry-after'))]
    const result = JSON.parse(await readBoundedText(resp, MAX_RESPONSE_BYTES))?.result
    const text = result?.content?.[0]?.text
    if (typeof text !== 'string') return [null, 'invalid service response']
    if (result.isError) return [null, text]
    const answer = JSON.parse(text)
    return Array.isArray(answer?.verdicts) ? [[...verdictsOf(answer), ...gapNotes(answer)], null] : [null, 'invalid service response']
  } catch (exc) {
    return [null, (exc && exc.message) || 'no answer within 3 seconds']
  } finally {
    clearTimeout(timer)
  }
}

/** [verdicts, null] or [null, why not]. On HTTP 429 it waits a Retry-After up to MAX_RETRY_AFTER_S and tries once more, when that ends before `until`. */
export async function askService(wanted, fetchImpl = fetch, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)), until = Infinity) {
  const first = await callOnce(wanted, fetchImpl)
  if (first[2] === undefined) return first
  const ends = Date.now() + first[2] * 1000 + TIMEOUT_MS
  if (first[2] > MAX_RETRY_AFTER_S || ends > until) return [null, RATE_LIMITED] // a longer wait would outlast the hook timeout
  await sleep(first[2] * 1000)
  const second = await callOnce(wanted, fetchImpl)
  return second[2] === undefined ? second : [null, RATE_LIMITED]
}

/** [verdicts, null] or [null, why not] of one request: a lockfile check has no time to wait and try again. */
async function askOnce(wanted) {
  const answer = await callOnce(wanted, fetch)
  return answer[2] === undefined ? answer : [null, RATE_LIMITED]
}

function askFor(client, message) {
  if (client === 'antigravity') return { decision: 'ask', reason: message }
  if (client === 'copilot') return { permissionDecision: 'ask', permissionDecisionReason: message }
  if (client === 'windsurf') return { _exit_code: 2, _stderr: message }
  if (client === 'cursor') return { permission: 'ask', user_message: message, agent_message: message }
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: message } }
}

function isOn(setting) {
  return /^(?:1|true|yes)$/i.test(String(setting || '').trim())
}

function isFailClosed(env = process.env) {
  return isOn(env.VORDIX_FAIL_CLOSED)
}

/** A regular file as text without byte order marks; null when it is not there. Anything else, or a file over `limit`, is an error. */
function readText(path, limit = MAX_SETTINGS_BYTES) {
  if (path === devNull) return ''
  let fd
  try {
    if (!statSync(path).isFile()) throw new Error('no regular file') // a pipe would wait, a device need not end
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
  } catch (error) {
    if (['ENOENT', 'ENOTDIR'].includes(error.code)) return null
    throw error
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error('no regular file')
    const bytes = Buffer.allocUnsafe(limit + 1)
    let size = 0
    for (let n = 1; n > 0 && size <= limit; size += n) n = readSync(fd, bytes, size, limit + 1 - size, null)
    if (size > limit) throw new RangeError('too large')
    return bytes.toString('utf8', 0, size).replace(/\uFEFF/g, '').replace(/\r\n?/g, '\n')
  } finally {
    closeSync(fd)
  }
}

/** The lines of a text, as long as there is time. */
function* linesOf(text) {
  let count = 0
  for (const line of text.split('\n')) {
    if (++count % 1024 === 0) inTime()
    yield line
  }
}

/** Whether a name is `rule` or below it, or starts with a rule that ends with - / : . _ or *. */
function matchesPrefix(name, rule) {
  const n = name.toLowerCase()
  const r = rule.trim().toLowerCase()
  if (!r) return false
  if (r.endsWith('*')) return n.startsWith(r.slice(0, -1))
  if (r.startsWith('@') && !r.includes('/')) return n === r || n.startsWith(r + '/')
  if (/[/:._-]$/.test(r)) return n.startsWith(r)
  return n === r || n.startsWith(r + '/') || n.startsWith(r + ':')
}

/** The parts of a pattern of Go's path.Match: '*' or a test for one letter; null when Go cannot read it. */
function goGlob(glob) {
  const part = /\*+|\?|\\(.)|\[(\^?)((?:(?:\\.|[^\\\]-])(?:-(?:\\.|[^\\\]-]))?)+)\]|[^\\[]/gsy
  const parts = []
  while (part.lastIndex < glob.length) {
    const m = part.exec(glob)
    if (!m) return null
    if (m[3]) {
      const ranges = [...m[3].matchAll(/\\?(.)(?:-\\?(.))?/gs)].map(r => [r[1], r[2] ?? r[1]])
      parts.push(c => ranges.some(([from, to]) => from <= c && c <= to) !== (m[2] === '^'))
    } else if (m[0][0] === '*') parts.push('*')
    else parts.push(m[0] === '?' ? c => c !== '/' : c => c === (m[1] ?? m[0]))
  }
  return parts
}

/** Whether the parts of a pattern match all of a name. Only the last * is tried again, so the time stays short. */
function globMatches(parts, name) {
  let at = 0
  let star = -1
  let from = 0
  for (let i = 0; i < name.length;) {
    if (parts[at] === '*') { star = at++; from = i }
    else if (parts[at]?.(name[i])) { at++; i++ }
    else if (star >= 0 && name[from] !== '/') { at = star + 1; i = ++from }
    else return false
  }
  while (parts[at] === '*') at++
  return at === parts.length
}

/** Whether a module path matches a list like GOPRIVATE: as Go does, each glob is held against as many first elements of the path. */
function matchesGo(list, name) {
  const elements = name.split('/')
  return list.split(',').some((entry) => {
    inTime()
    const glob = entry.replace(/\/$/, '')
    if (!glob) return false
    if (glob.length > MAX_WORD) return true // no real pattern: keep the name here
    const count = glob.split('/').length
    const parts = count <= elements.length ? goGlob(glob) : null
    return Boolean(parts) && globMatches(parts, elements.slice(0, count).join('/'))
  })
}

const OWN_GO = /\$(?:(?:env:)?(?:GOPRIVATE|GONOSUMDB|GONOPROXY)\b|\{(?:env:)?(?:GOPRIVATE|GONOSUMDB|GONOPROXY)\})/g

/** The files in which `go env -w` keeps its values. */
function goFiles(where, env, home) {
  const named = [env.GOENV, ...where.vars.filter(([name]) => /^GOENV$/i.test(name)).map(([, value]) => value)].filter(Boolean)
  const files = named.filter(value => value !== 'off').flatMap(value => namedFiles(value, where))
  if (files.includes(null)) throw new Error('a file with a name that is not known')
  if (env.GOENV) return files
  return [...files, ...[home, ...where.homes.filter(Boolean)].map((place) => {
    const config = { darwin: join(place, 'Library', 'Application Support'), win32: env.AppData || env.APPDATA || place }[process.platform]
    return join(config ?? (env.XDG_CONFIG_HOME || join(place, '.config')), 'go', 'env')
  })]
}

/** The patterns of private Go modules: GOPRIVATE, GONOSUMDB and GONOPROXY of the environment, `go env -w` or the command. */
function goPatterns(where, env, home) {
  const saved = goFiles(where, env, home).map(file => (readText(file) ?? '').split('\n'))
  const inFiles = name => saved.map(lines => lines.findLast(line => line.startsWith(name + '='))?.slice(name.length + 1).trim() ?? '')
  const here = where.vars.filter(([name]) => /^GO(?:P|NO)/i.test(name)).map(([, value]) => value)
  const found = [...['GOPRIVATE', 'GONOSUMDB', 'GONOPROXY'].flatMap(name => env[name] || inFiles(name)), ...here]
  const patterns = found.join(',').replace(OWN_GO, '') // GOPRIVATE=$GOPRIVATE,x adds to the values that are already here
  const globs = new Set(patterns.split(','))
  if (globs.size > MAX_GLOBS || /[$`%]/.test(patterns)) throw new Error('too many patterns, or a variable')
  return [...globs].join(',')
}

// Where the packages of an ecosystem come from, as the settings say: PUBLIC, PRIVATE, or UNCLEAR when the hook cannot
// tell. Two sources that differ: the higher number counts, so no doubt ever sends a name.
const PUBLIC = 0
const PRIVATE = 1
const UNCLEAR = 2
const PUBLIC_HOSTS = { npm: PUBLIC_NPM_HOSTS, pypi: PUBLIC_PYPI_HOSTS }
const PUBLIC_INDEX_HOSTS = { npm: PUBLIC_NPM_HOSTS, pypi: new Set([...PUBLIC_PYPI_HOSTS, 'test.pypi.org', 'download.pytorch.org']) }

/** What settings say. main: the default registry; scopes: npm scopes with their own; unclear: a file or a name that cannot be read. */
const newSources = () => ({ main: undefined, scopes: new Map(), unclear: false })

function keepSource(sources, scope, state) {
  if (scope) sources.scopes.set(scope, Math.max(sources.scopes.get(scope) ?? PUBLIC, state))
  else sources.main = Math.max(sources.main ?? PUBLIC, state)
}

/** The host of an http(s) URL in small letters, or '' when it is no plain URL. */
function hostOf(url) {
  return /^https?:\/\/(?:[^/?#@\s\\]*@)?([a-z0-9.-]+)(?::\d*)?(?:[/?#]|$)/i.exec(url)?.[1].toLowerCase() ?? ''
}

/** Whether a URL is on a public registry of the ecosystem. */
const isPublicUrl = (eco, url) => PUBLIC_HOSTS[eco].has(hostOf(String(url ?? '')))

/** What a value says that names one or more registries. */
function sourceOf(eco, value) {
  const urls = value.match(/https?:\/\/[^\s"',\]}]*/gi) ?? []
  if (value.includes('$')) return UNCLEAR
  if (!urls.length) return /[^\s"',[\]{}]/.test(value) ? UNCLEAR : PUBLIC
  return Math.max(...new Set(urls.map(url => (!hostOf(url) ? UNCLEAR : PUBLIC_INDEX_HOSTS[eco].has(hostOf(url)) ? PUBLIC : PRIVATE))))
}

/** Keep a setting of npm: registry=... or @scope:registry=... */
function npmSetting(sources, name, value) {
  const key = name.toLowerCase().replace(/\[\]$/, '')
  if (key.startsWith('//')) return // the login of a registry
  if (key.includes('$')) sources.unclear = true
  else if (key === 'registry' || key === 'reg') keepSource(sources, '', sourceOf('npm', value))
  else if (key.endsWith(':registry')) keepSource(sources, key.slice(0, -9), sourceOf('npm', value))
}

/** The settings of an INI or TOML text: [section, key, value, whether the line belongs to the key of a line before it]. */
function* settingsIn(text, key = /^["']?([^\s"'=]+)["']?\s*=/) {
  let section = ''
  let name = ''
  for (const raw of linesOf(text)) {
    const line = raw.trim()
    if (!line || line[0] === '#' || line[0] === ';') continue
    if (/^\[\[?[^"'{[]/.test(line)) {
      section = line.replace(/^\[+/, '').split(']')[0].replace(/["']/g, '').trim().toLowerCase()
      name = ''
      continue
    }
    const m = key.exec(line)
    const starts = m && !m[1].includes('://') && m[1][0] !== '{'
    if (starts) name = m[1]
    yield [section, name, starts ? line.slice(m[0].length) : line, !starts]
  }
}

function readNpmrc(sources, text) {
  for (const [, key, value, more] of settingsIn(text)) if (!more) npmSetting(sources, key, value)
}

/** .yarnrc of Yarn 1: registry "https://..." */
function readYarnrc(sources, text) {
  for (const line of linesOf(text)) {
    const m = /^\s*["']?([^\s"'=#]+)["']?[\s=]/.exec(line)
    if (m) npmSetting(sources, m[1], line.slice(m[0].length))
  }
}

/** bunfig.toml: install.registry and install.scopes, each a URL or a table with a url. */
function readBunfig(sources, text) {
  for (const [section, key, value] of settingsIn(text)) {
    const path = `${section}.${key}`.replace(/["']/g, '').replace(/^\./, '').toLowerCase()
    if (path === 'install.scopes') sources.unclear = true // {a = b} on one line is not read
    const scope = /^install\.scopes\.@?([^.]+)(?:\.url)?$/.exec(path)?.[1]
    if (!scope && !/^install\.registry(?:\.url)?$/.test(path)) continue
    keepSource(sources, scope ? `@${scope}` : '', sourceOf('npm', /[{,]\s*url\s*=\s*("[^"]*"|'[^']*')/.exec(value)?.[1] ?? value))
  }
}

/** A key at the start of a line. */
function readYamlTop(sources, key, value) {
  if (key === 'npmRegistryServer' || key === 'registry') keepSource(sources, '', sourceOf('npm', value))
  if ((key === 'npmScopes' || key === 'registries') && value.trim()) sources.unclear = true // {a: b} on one line is not read
}

/** .yarnrc.yml of Yarn 2 and later (npmRegistryServer, npmScopes) and pnpm-workspace.yaml (registry, registries). */
function readYaml(sources, text) {
  let top = ''
  let scope = ''
  let depth = 0
  for (const line of linesOf(text)) {
    const m = /^( *)(["']?)([^\s"':#]+)\2:(?:\s|$)/.exec(line)
    if (!m) continue
    const [, indent, , key] = m
    const value = line.slice(m[0].length).replace(/(?:^|\s)#.*/s, '')
    if (!indent) {
      top = key
      depth = 0
      readYamlTop(sources, key, value)
      continue
    }
    depth ||= indent.length
    if (indent.length === depth) scope = '@' + key.replace(/^@/, '').toLowerCase()
    if (top === 'registries') keepSource(sources, key === 'default' ? '' : scope, sourceOf('npm', value))
    else if (top === 'npmScopes' && (key === 'npmRegistryServer' || (indent.length === depth && value.trim()))) {
      keepSource(sources, scope, sourceOf('npm', value))
    }
  }
}

const INDEX_KEY = /^(?:tool\.uv\.)?(?:pip\.)?(?:(?:extra-|default-)?index-url|default-index|find-links|index(?:\.url)?)$|^tool\.(?:poetry|pdm)\.source\.url$/

/** The indexes of uv.toml and pyproject.toml. */
function readToml(sources, text) {
  for (const [section, key, value] of settingsIn(text)) {
    if (INDEX_KEY.test(`${section}.${key}`.replace(/^\./, ''))) keepSource(sources, '', sourceOf('pypi', value))
  }
}

/** The indexes of pip.conf; there `key: value` counts too. */
function readPipConf(sources, text) {
  for (const [, key, value] of settingsIn(text, /^([\w-]+)\s*(?:=|:(?!\/\/))/)) {
    if (/^(?:(?:extra-)?index-url|find-links)$/.test(key.toLowerCase().replace(/_/g, '-'))) keepSource(sources, '', sourceOf('pypi', value))
  }
}

/** A variable for npm, pnpm, Yarn or Bun: keep the registry it names, or return the settings file it names. */
function readNpmVariable(sources, name, value) {
  const key = name.replace(/^pnpm_/, 'npm_')
  if (key === 'yarn_rc_filename') return [[value, readYaml]]
  if (/^(?:yarn_registry|yarn_npm_registry_server|bun_config_registry)$/.test(key)) keepSource(sources, '', sourceOf('npm', value))
  if (!key.startsWith('npm_config_')) return []
  const setting = key.slice(11).replace(/(?!^)_/g, '-')
  if (setting === 'userconfig' || setting === 'globalconfig') return [[value, readNpmrc]]
  if (setting === 'prefix') return [[join(value, 'etc', 'npmrc'), readNpmrc]]
  npmSetting(sources, setting, value)
  return []
}

/** A variable for pip or uv: keep the index it names, or return the settings file it names. */
function readPythonVariable(sources, key, value) {
  if (/^(?:pip|uv)_(?:(?:extra_)?index_url|pypi_url|default_index|index|find_links)$/.test(key)) {
    keepSource(sources, '', sourceOf('pypi', value))
  }
  if (/^uv_(?:project|working_dir(?:ectory)?)$/.test(key)) return ['pyproject.toml', 'uv.toml'].map(name => [join(value, name), readToml])
  return /^(?:pip|uv)_config_file$/.test(key) ? [[value, key.startsWith('uv') ? readToml : readPipConf]] : []
}

/** The variables of the environment and the command that name a registry or a settings file; the files among them. */
function readVariables(sources, eco, variables) {
  const read = { npm: readNpmVariable, pypi: readPythonVariable }[eco]
  return variables.flatMap(([name, value]) => (read && value ? read(sources, name.toLowerCase(), value) : []))
}

/** The settings files of the user and the machine. */
function userFiles(eco, env, home) {
  const configs = [join(home, '.config'), env.XDG_CONFIG_HOME].filter(Boolean)
  const roaming = env.APPDATA ? [env.APPDATA] : []
  if (eco === 'npm') {
    return [...['/etc/npmrc', '/usr/etc/npmrc', '/usr/local/etc/npmrc', ...roaming.map(d => join(d, 'npm', 'etc', 'npmrc')), ...configs.map(d => join(d, 'pnpm', 'rc'))].map(f => [f, readNpmrc]),
      ...[home, ...configs].map(d => [join(d, '.bunfig.toml'), readBunfig])]
  }
  const pip = [...configs, ...roaming, join(home, 'Library', 'Application Support'), '/etc/xdg'].map(d => join(d, 'pip', d === env.APPDATA ? 'pip.ini' : 'pip.conf'))
  const environments = [env.VIRTUAL_ENV, env.CONDA_PREFIX].filter(Boolean).map(d => join(d, 'pip.conf'))
  return [...[...pip, ...environments, '/etc/pip.conf', join(home, '.pip', 'pip.conf'), join(home, 'pip', 'pip.ini')].map(f => [f, readPipConf]),
    ...[...configs, ...roaming, '/etc'].map(d => [join(d, 'uv', 'uv.toml'), readToml])]
}

const FOLDER_FILES = {
  npm: [['.npmrc', readNpmrc], ['.yarnrc', readYarnrc], ['.yarnrc.yml', readYaml], ['bunfig.toml', readBunfig], ['pnpm-workspace.yaml', readYaml]],
  pypi: [['pyproject.toml', readToml], ['uv.toml', readToml]],
}

/** A path with $HOME as ~ and $PWD as the folder; any other variable stays. */
function knownStart(value) {
  return value.replace(/^(?:\$HOME|\$\{HOME\}|\$env:(?:HOME|USERPROFILE)|%USERPROFILE%)(?=[\\/]|$)/i, '~')
    .replace(/^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`)(?=[\\/]|$)/, '.')
}

/** The files that the value of a setting can mean, seen from each folder; with a null when the hook cannot tell. */
function namedFiles(raw, where) {
  const value = knownStart(raw)
  if (/^~(?:[\\/]|$)/.test(value)) return [pathFrom(null, value), ...where.homes.map(home => home && pathFrom(home, '.' + value.slice(1)))]
  if (!where.sure && !isAbsolute(value)) return [null]
  return [...where.folders].map(dir => pathFrom(dir, value))
}

/** The settings files of npm or pypi, each with its reader: of the folders, the user, the machine, the environment and the command. */
function settingsFiles(sources, eco, where, env, home) {
  const named = [...readVariables(sources, eco, [...Object.entries(env), ...where.vars]), ...where.files.filter(([of]) => of === eco).map(([, file, read]) => [file, read])]
  const wanted = new Map(named.flatMap(([value, read]) => namedFiles(value, where).map(path => [path, read])))
  const homes = [home, ...where.homes].filter(Boolean)
  for (const [file, read] of homes.flatMap(place => userFiles(eco, env, place))) wanted.set(file, read)
  const places = new Set()
  for (const start of [...where.folders, ...homes]) {
    for (let d = start; d && !places.has(d); d = dirname(d)) { inTime(); places.add(d) }
  }
  for (const d of places) for (const [name, read] of FOLDER_FILES[eco]) wanted.set(join(d, name), read)
  return wanted
}

/** What the settings of the folders, the user, the machine, the environment and the command say about npm or pypi. */
function sourcesOf(eco, where, env, home) {
  const sources = newSources()
  for (const [file, read] of settingsFiles(sources, eco, where, env, home)) {
    inTime()
    try {
      if (file === null) throw new Error('a file with a name that is not known')
      read(sources, readText(file) ?? '')
    } catch (error) {
      if (error instanceof TimeLimit) throw error
      sources.unclear = true
    }
  }
  return sources
}

/** What the options of one command say about the registry of npm or pypi. */
function optionSources(eco, options) {
  const sources = newSources()
  for (const [key, value] of options) {
    if (eco === 'npm') npmSetting(sources, key, value)
    else if (/^(?:i|f|find-links|(?:extra-|default-)?index-url|pypi-url|index|default-index)$/.test(key)) keepSource(sources, '', sourceOf('pypi', value))
    else if (key === 'pip-args' && /index|find-links|(?:^|\s)-[if]/.test(value)) keepSource(sources, '', sourceOf('pypi', value))
  }
  return sources
}

/**
 * What decides whether a name may leave this machine.
 *
 * @param {string[]} ecosystems - The ecosystems of the packages.
 * @param {{ folders: Iterable<string>, sure: boolean, vars: string[][], files: any[][], homes: (string | null)[] }} where -
 *   The folders the command uses, whether these are all, and the variables, settings files and home folders it names.
 * @param {Record<string, string | undefined>} env - The environment.
 * @param {string} home - The home folder.
 */
function rulesFor(ecosystems, where, env, home) {
  const rules = { sure: where.sure, skip: String(env.VORDIX_SKIP_SCOPES || '').split(',').map(s => s.trim()).filter(Boolean), go: '', own: new Map() }
  for (const eco of ['npm', 'pypi']) if (ecosystems.includes(eco)) rules[eco] = sourcesOf(eco, where, env, home)
  if (!ecosystems.includes('go')) return rules
  try {
    rules.go = goPatterns(where, env, home)
  } catch {
    rules.go = null
  }
  return rules
}

/** Why the name of a package stays here: PRIVATE, 'registry' (the default registry is private), UNCLEAR, or PUBLIC when it can be sent. */
function whyKept(rules, p, options = [], written = p.name) {
  inTime()
  if (rules.skip.some(r => matchesPrefix(p.name, r) || matchesPrefix(written, r))) return PRIVATE
  if (p.ecosystem === 'go') return rules.go === null ? UNCLEAR : matchesGo(rules.go, p.name) ? PRIVATE : PUBLIC
  const set = rules[p.ecosystem]
  if (!set) return PUBLIC
  const own = rules.own.get(options) ?? optionSources(p.ecosystem, options)
  rules.own.set(options, own) // once for all packages of a command
  if (set.unclear || own.unclear) return UNCLEAR
  const scope = p.ecosystem === 'npm' && p.name.startsWith('@') ? p.name.split('/')[0].toLowerCase() : ''
  const states = [set, own].map(s => s.scopes.get(scope)).filter(s => s !== undefined)
  if (scope && (states.length || !rules.sure)) return Math.max(rules.sure ? PUBLIC : UNCLEAR, ...states)
  const main = p.ecosystem === 'npm' ? own.main ?? set.main : Math.max(own.main ?? PUBLIC, set.main ?? PUBLIC)
  return main === PRIVATE ? 'registry' : main ?? PUBLIC
}

/** Drop the packages whose name stays here: VORDIX_SKIP_SCOPES, GOPRIVATE and the like, private npm scopes and private registries. */
export function filterPrivatePackages(wanted, { env = process.env, cwd = process.cwd(), home = homedir() } = {}) {
  const rules = rulesFor(wanted.map(p => p.ecosystem), { folders: cwd ? [cwd] : [], sure: true, vars: [], files: [], homes: [] }, env, home)
  return wanted.filter(p => whyKept(rules, p) === PUBLIC)
}

const PACKAGE = String.raw`(?:@[^/@\s]+/)?[^/@\s]+`
const OWN = /^(?:workspace|link|file|portal|root):/ // code of the project itself
const PNPM_KEY = new RegExp(`^ {2}(['"]?)/?(${PACKAGE})[@/]([^\\s'"]+)\\1:(?:\\s|$)`)
const RESOLVED = new RegExp(`^(${PACKAGE})@(.+)$`)
const YARN_NAME = new RegExp(`^(${PACKAGE})@(?:npm:(${PACKAGE})(?:@|$))?`)

/** Whether a URL is the tarball of this npm package on a public registry; a lockfile can name any other. */
function isPublicTarball(name, url) {
  try {
    return isPublicUrl('npm', url) && decodeURIComponent(new globalThis.URL(url).pathname).startsWith(`/${name}/-/`)
  } catch { return false }
}

// The parsers give entries [name, version, source]. source: true from a public registry, false from elsewhere (git, a
// URL, a private registry), null from the default registry of the settings. The project's own code is left out.

function npmLock(text) {
  const out = []
  for (const [path, p] of Object.entries(JSON.parse(text).packages)) {
    const at = path.lastIndexOf('node_modules/')
    if (at < 0 || p.link) continue
    const name = p.name ?? path.slice(at + 13)
    out.push([name, p.version, p.resolved === undefined ? null : isPublicTarball(name, p.resolved)])
  }
  return out
}

function pnpmLock(text) {
  const out = []
  let inside = false
  for (const line of linesOf(text)) {
    if (/^\S/.test(line)) inside = line.startsWith('packages:')
    if (!inside) continue
    const key = PNPM_KEY.exec(line)
    const tarball = /tarball:\s*['"]?([^\s,'"}]+)/.exec(line)
    if (key) out.push([key[2], key[3].replace(/[(_].*$/, ''), OWN.test(key[3]) ? undefined : null])
    if (tarball && out.length) {
      const last = out[out.length - 1]
      if (last[2] !== undefined) last[2] = isPublicTarball(last[0], tarball[1])
    }
  }
  return out.filter(p => p[2] !== undefined)
}

/** The entry of a block of a yarn.lock: its first line, and the version, resolution and resolved below it. */
function yarnEntry({ header, version, resolution, resolved }) {
  if (resolution) { // Yarn 2 and later
    const [, name, from] = RESOLVED.exec(resolution) ?? []
    return OWN.test(from ?? '') ? [] : [[name, version, from === `npm:${version}` ? null : false]]
  }
  const [, name, alias] = YARN_NAME.exec(header) ?? []
  return [[alias ?? name, version, isPublicTarball(alias ?? name, resolved)]]
}

function yarnLock(text) {
  const blocks = []
  for (const line of linesOf(text)) {
    if (/^[^\s#]/.test(line)) blocks.push({ header: line.endsWith(':') ? /^"?([^\s,"#:][^,"]*)/.exec(line)?.[1] : '' })
    const m = /^ {2}(version|resolution|resolved):? "?([^"\s]+)/.exec(line)
    if (m && blocks.length) blocks[blocks.length - 1][m[1]] ??= m[2]
  }
  return blocks.filter(b => b.header && !b.header.startsWith('__metadata')).flatMap(yarnEntry)
}

function bunLock(text) {
  const out = []
  for (const [spec, registry] of Object.values(JSON.parse(text.replace(/,(\s*[}\]])/g, '$1')).packages)) {
    const [, name, version] = RESOLVED.exec(spec) ?? []
    if (OWN.test(version ?? '')) continue
    out.push([name, version, registry === '' ? null : isPublicUrl('npm', registry)])
  }
  return out
}

/** Keep one key of a package or of its source table; the first one counts. */
function keepTomlKey(block, section, m) {
  if (section === '[[package]]' && m[1] === 'source') block.source ??= [m[2], m[3]]
  else if (section === '[package.source]' && !m[2]) block[`source.${m[1]}`] ??= m[3]
  else if (section === '[[package]]' && !m[2]) block[m[1]] ??= m[3]
}

/** The keys of each [[package]] of a TOML lockfile; its source is [kind, url]. */
function tomlBlocks(text) {
  const blocks = []
  let section = ''
  for (const line of linesOf(text)) {
    if (line[0] === '[') {
      section = line.trim()
      if (section === '[[package]]') blocks.push({})
    }
    const m = /^(\w+) = (?:\{ (\w+) = )?"([^"]*)"/.exec(line)
    const block = blocks[blocks.length - 1]
    if (!m || !block) continue
    keepTomlKey(block, section, m)
  }
  return blocks
}

/** uv.lock and poetry.lock. */
function tomlLock(text) {
  return tomlBlocks(text).map((b) => {
    const [type, url] = b.source ?? [b['source.type'], b['source.url']]
    return [b.name, b.version, type ? isPublicUrl('pypi', url) : true, type]
  }).filter(b => !['virtual', 'editable', 'directory', 'path', 'file'].includes(b[3]))
}

/** The name and exact version of a line of a requirements file, or nothing. */
function requirement(line) {
  const [text] = line.split(/;|\s--/, 1)
  return /^([\w.-]+)\s*(?:\[[^\]]*\]\s*)?={2,3}\s*([\w.!+-]+)$/.exec(text.trim()) ?? []
}

function requirements(text) {
  const out = []
  let source = null
  for (const raw of linesOf(text.replace(/\\\n/g, ' '))) {
    const line = raw.split(/(?:^|\s)#/, 1)[0].trim()
    const indexes = line.startsWith('-') ? [...line.matchAll(/(?:^|\s)(?:-i[\s=]*|--(?:extra-)?index-url[\s=]+)(\S+)/g)] : []
    if (indexes.length) {
      if (!indexes.every(m => isPublicUrl('pypi', m[1]))) source = false
    } else if (/^(?:-r|-e|--requirement|--editable)/.test(line)) {
      out.push(['', '', false]) // another file, or a project
    } else if (line && !line.startsWith('-')) {
      const [, name, version] = requirement(line)
      out.push([name, version, null])
    }
  }
  return source === false ? out.map(([name, version]) => [name, version, false]) : out
}

const LOCK_PARSERS = {
  'package-lock.json': ['npm', npmLock], 'npm-shrinkwrap.json': ['npm', npmLock], 'pnpm-lock.yaml': ['npm', pnpmLock],
  'yarn.lock': ['npm', yarnLock], 'bun.lock': ['npm', bunLock], 'bun.lockb': ['npm', null], 'uv.lock': ['pypi', tomlLock], 'poetry.lock': ['pypi', tomlLock],
}

/**
 * Read a lockfile or requirements file on this machine.
 *
 * @returns {{ error: string } | { packages: object[], others: number }} The packages of public registries with an exact
 *   version, without the private names; and how many others there are (git, URL, private registry, no exact version).
 */
function readLock({ dir, file, options }, where, env, home) {
  const name = basename(file)
  const [eco, parse] = Object.hasOwn(LOCK_PARSERS, name) ? LOCK_PARSERS[name] : ['pypi', requirements]
  const path = resolve(dir ?? '/', file)
  let entries
  try {
    const text = parse && (dir || isAbsolute(file)) ? readText(path, MAX_LOCK_BYTES) : null
    if (text === null) return { error: 'could not be read' }
    entries = parse(text)
  } catch (error) {
    if (error instanceof TimeLimit) throw error
    return { error: error instanceof RangeError ? `is over ${MAX_LOCK_BYTES / 1e6} MB` : 'could not be read' }
  }
  const rules = rulesFor([eco], { ...where, folders: new Set([...where.folders, dir ?? dirname(path)]) }, env, home)
  const wanted = new Map()
  const others = new Set()
  for (const [pkg, version, source] of entries) {
    const readable = typeof pkg === 'string' && typeof version === 'string' && /^(?:@[\w.~-]+\/)?[\w.~-]{1,214}$/.test(pkg) && /^\d[\w.!+-]{0,99}$/.test(version)
    const entry = { ecosystem: eco, name: pkg, version }
    const why = readable && source !== false ? whyKept(rules, entry, options) : UNCLEAR
    if (why === PUBLIC || (why === 'registry' && source)) wanted.set(`${pkg}@${version}`, entry)
    else if (why !== PRIVATE) others.add(pkg ? `${pkg}@${version}` : others.size)
  }
  return { packages: [...wanted.values()], others: others.size }
}

const note = text => ({ verdict: 'not_checked', note: text })
const HOW_TO_CHECK = 'check it with check_manifest or POST /v1/check/file'

/**
 * What is said of the versions under 3 days old: a few keep their own note, more get one together per kind of note.
 *
 * @param {object[]} young - Their verdicts.
 * @param {string} label - What the note starts with.
 * @param {string} among - The words after their number.
 * @param {(more: number) => string} hint - Where to read more, for the number of those that are not named.
 * @returns {object[]} The verdicts or the notes.
 */
function youngNotes(young, label, among, hint) {
  if (young.length <= MAX_YOUNG) return young
  const kinds = new Map()
  for (const v of young) {
    const words = v.age_note.split(/ \(|: released|\. /, 1)[0]
    kinds.set(words, [...(kinds.get(words) ?? []), v.package])
  }
  return [...kinds].map(([words, names]) => {
    const more = names.length - MAX_YOUNG_NAMES
    return { verdict: TOO_NEW, note: `${label}${words}: ${names.length}${among} released less than 3 days ago: ${names.slice(0, MAX_YOUNG_NAMES).join(', ')}${more > 0 ? ` and ${more} more` : ''}${hint(more)}` }
  })
}

/** The verdicts on the packages of a command, with one note together for many young versions; their other warnings stay. */
function withYoung(verdicts) {
  const notes = youngNotes(verdicts.filter(isYoung), '', ' packages', () => ' (check_packages says what to do for each)')
  return notes.some(v => v.verdict === TOO_NEW) ? [...verdicts.map(v => (isYoung(v) ? { ...v, age_note: '' } : v)), ...notes] : verdicts
}

/**
 * Check the packages of a lockfile install, in calls of LOCK_BATCH, until the limits of packages or of time.
 *
 * @returns {Promise<[object[], boolean]>} The findings and notes, and whether the check is complete.
 */
async function checkLock(manifest, where, started, fetcher, env, home) {
  const name = manifest.file ? basename(manifest.file) : 'a lockfile or manifest'
  if (!manifest.file || name === 'package.json' || name.endsWith('.toml')) return [[fileNote(manifest)], false]
  readUntil = started + BUDGET_MS - TIMEOUT_MS
  let lock
  try {
    lock = readLock(manifest, where, env, home)
  } catch {
    lock = { error: 'was not read (time limit)' }
  }
  if (lock.error) return [[note(`${manifest.label} not checked: ${name} ${lock.error}`)], false]
  const verdicts = []
  let why = lock.packages.length > MAX_LOCK_PACKAGES ? `the limit is ${MAX_LOCK_PACKAGES}` : ''
  for (let i = 0; i < Math.min(lock.packages.length, MAX_LOCK_PACKAGES); i += LOCK_BATCH) {
    if (Date.now() - started > BUDGET_MS - TIMEOUT_MS) { why = 'time limit'; break }
    const [answer, error] = await fetcher(lock.packages.slice(i, Math.min(i + LOCK_BATCH, MAX_LOCK_PACKAGES)))
    if (!answer) { why = error === RATE_LIMITED ? 'rate limited' : `no answer: ${error}`; break }
    verdicts.push(...answer)
  }
  const found = verdicts.filter(v => FINDINGS.includes(v?.verdict)).sort((a, b) => FINDINGS.indexOf(a.verdict) - FINDINGS.indexOf(b.verdict))
  const checked = found.length + verdicts.filter(v => v?.verdict === 'no_known_problem').length
  const total = lock.packages.length + lock.others
  const out = [...found.slice(0, MAX_LOCK_FINDINGS), ...verdicts.filter(v => v?.verdict === DATA_GAP)]
  if (found.length > MAX_LOCK_FINDINGS) out.push(note(`${manifest.label}: ${found.length - MAX_LOCK_FINDINGS} more packages in ${name} have findings; ${HOW_TO_CHECK}`))
  out.push(...youngNotes(verdicts.filter(isYoung), `${manifest.label}: `, ` of ${total} packages in ${name},`, more => (more > 0 ? ` (${HOW_TO_CHECK})` : '')))
  if (checked < total) {
    const reasons = [why, lock.others ? `${lock.others} from git, a URL or a registry that is private or not clear, or without an exact version` : ''].filter(Boolean)
    out.push(note(`${manifest.label}: ${total - checked} of ${total} packages in ${name} were not checked (${reasons.join('; ') || 'not known to the service'}); ${HOW_TO_CHECK}`))
  }
  return [out, !why]
}

/** The note of an install that names a file and no package. */
function fileNote({ label, file }) {
  return note(`${label} not checked: this installs from ${file ? basename(file) : 'a lockfile or manifest'}; ${HOW_TO_CHECK}`)
}

/**
 * Check up to MAX_PACKAGES items via `fetcher`, preserving malware blocking on padded commands.
 *
 * @param {object[]} wanted - The packages; none sends nothing.
 * @param {string} client - The client, as `extractCommand` names it.
 * @param {(batch: object[]) => Promise<any>} fetcher - Asks the service: [verdicts, null] or [null, why not].
 * @param {Record<string, string | undefined>} env - The environment.
 * @param {object[]} extra - Verdicts and notes of the same command that are already known.
 * @param {boolean} incomplete - Whether a lockfile check in `extra` did not finish.
 * @returns {Promise<Record<string, any>>} The answer to the client.
 */
export async function evaluatePackages(wanted, client, fetcher = askService, env = process.env, extra = [], incomplete = false) {
  let verdicts = []
  let failure = ''
  if (wanted.length) {
    const [answer, err] = await fetcher(wanted.slice(0, MAX_PACKAGES))
    if (answer) verdicts = answer
    else if (err === RATE_LIMITED) failure = 'Vordix Security: rate limited, this install was not checked. A 429 is no verdict on these packages: check them again later.'
    else failure = `Vordix Security did not answer (${String(err || 'unknown error').replace(/[^\x20-\x7e]/g, ' ').slice(0, 200)}); not checked.`
  }
  if (wanted.length > MAX_PACKAGES && !failure) {
    extra = [{ package: `${wanted.length - MAX_PACKAGES} more packages`, verdict: 'not_checked', reason: `only the first ${MAX_PACKAGES} packages were checked` }, ...extra]
  }
  try {
    const all = [...withYoung(verdicts), ...extra]
    const found = all.some(v => FINDINGS.includes(v.verdict))
    if (found || !(failure || (incomplete && isFailClosed(env)))) return decide(failure ? [...all, note(failure)] : all, client)
  } catch {
    failure = 'Vordix Security returned an unreadable response; not checked.'
  }
  const text = [failure || 'Vordix Security:', ...new Set(byWeight(extra).map(line))].join(failure ? ' | ' : ' ')
  return isFailClosed(env) ? askFor(client, `${text} VORDIX_FAIL_CLOSED=1 is set.`) : noteFor(client, text)
}

/** The packages whose names can be sent, each once, and a note for those that stay here for a reason the user may not know. */
function publicPackages(read) {
  const wanted = new Map()
  const kept = new Map()
  let rules = null
  for (const [i, p] of read.packages.entries()) {
    const { label, options, written } = read.uses[i]
    let why = UNCLEAR
    try {
      rules ??= rulesFor([...new Set(read.packages.map(q => q.ecosystem))], read, process.env, homedir())
      why = whyKept(rules, p, options, written)
    } catch { /* no time left, or a setting nobody expects: the name stays here */ }
    if (why === PUBLIC) wanted.set(`${p.ecosystem}\0${p.name}\0${p.version || ''}`, p)
    else if (why !== PRIVATE) kept.set(`${label}\0${why}`, (kept.get(`${label}\0${why}`) ?? 0) + 1)
  }
  const notes = [...kept].map(([key, count]) => {
    const [label, why] = key.split('\0')
    const reason = why === 'registry' ? 'a setting names a registry that is not public' : 'the hook cannot tell if the registry is public (a setting or a folder it cannot read)'
    return `${label}: ${count} package${count > 1 ? 's' : ''} not checked and not sent: ${reason}`
  })
  return [[...wanted.values()], notes]
}

/** Everything the hook answers to one input; {} is silence. */
async function answerTo(payload, started) {
  const [command, client] = extractCommand(payload)
  if (!command) return {}
  readUntil = started + LOCAL_MS
  const dir = extractFolder(payload)
  const read = inspect(command, dir)
  for (const path of [process.cwd(), ...read.folders]) {
    read.folders.add(path)
    try { read.folders.add(realpathSync(path)) } catch { /* not there yet */ }
  }
  const [wanted, kept] = publicPackages(read)
  const named = wanted.length ? await askService(wanted.slice(0, MAX_PACKAGES), fetch, undefined, started + BUDGET_MS) : null
  const extra = [...read.notes, ...kept].map(note)
  let incomplete = false
  for (const manifest of new Map(read.manifests.map(m => [`${m.label}\0${m.dir}\0${m.file}`, m])).values()) {
    if (!isOn(process.env.VORDIX_CHECK_LOCKFILE)) { extra.push(fileNote(manifest)); continue }
    const [verdicts, complete] = await checkLock(manifest, read, started, askOnce, process.env, homedir())
    extra.push(...verdicts)
    incomplete ||= !complete
  }
  if (!wanted.length && !extra.length) return {}
  return evaluatePackages(wanted, client, async () => named, process.env, extra, incomplete)
}

async function main() {
  const started = Date.now()
  let payload
  try {
    payload = JSON.parse(readFileSync(0, 'utf8'))
  } catch {
    return
  }
  let answer
  try {
    answer = await answerTo(payload, started)
  } catch {
    const text = 'Vordix Security: this command was not checked: the hook could not read it.'
    answer = isFailClosed() ? askFor(extractCommand(payload)[1], text) : noteFor(extractCommand(payload)[1], text)
  }
  if (answer._exit_code) {
    process.stderr.write((answer._stderr || '') + '\n')
    process.exit(answer._exit_code)
  }
  if (answer._stdout) {
    process.stdout.write(answer._stdout + '\n')
  } else if (Object.keys(answer).length) {
    process.stdout.write(JSON.stringify(answer) + '\n')
  }
}

function isMain() {
  try {
    if (!process.argv[1]) return false
    const self = realpathSync(fileURLToPath(import.meta.url))
    const entry = realpathSync(process.argv[1])
    return process.platform === 'win32' ? self.toLowerCase() === entry.toLowerCase() : self === entry
  } catch {
    return false
  }
}

if (isMain()) {
  await main()
}
