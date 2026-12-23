import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { API } from 'typescript/unstable/sync';
import { SyntaxKind, type Node } from 'typescript/unstable/ast';
import * as is from 'typescript/unstable/ast/is';

/**
 * The seam guard (reviews D and V1): which production modules can reach the test-only seed seam.
 * It asks the TypeScript compiler, not a regex: every module specifier of every file under
 * `<root>/src/` (static imports, re-exports, type-only imports, `import x = require(..)` and
 * `import("..")` types) is resolved by the checker, which normalises comments, escapes,
 * string-named bindings, `..` segments and every spelling of a path, and each resolved edge is
 * judged:
 *
 * - into `src/security/test-seam.ts`: refused from every module;
 * - into `src/security/token-issue.ts`: allowed only from `src/security/token.ts` and
 *   `src/security/test-seam.ts`;
 * - into `src/conformance/`: allowed only from `src/conformance/`. The conformance tools (the
 *   oracle, the vector generator) never ship, and `oracle/handshake-v2.ts` reaches the reference
 *   policy and the test hooks below, so no other module may reach them;
 * - into another module under `src/`: allowed, if what it resolves to is a source file there, never
 *   an ambient `declare module` (review G-seam-4);
 * - into `node_modules/`: allowed only for a bare specifier (a package name or `node:` built-in, never
 *   a relative or absolute path) resolving under `<modulesRoot>/node_modules/` (review G-seam-1;
 *   `modulesRoot` is the root, or the real tree a fixture copy borrows its packages from). A
 *   directory merely named `node_modules` elsewhere is an edge out of `src/`;
 * - from a module under `src/` outside `src/conformance/`, the one general rule (reviews GRD-2, GRD-5):
 *   only a built-in `SHIPPING_BUILTINS` names (the ones shipping code uses; adding one is a reviewed
 *   edit, review GRD3-1), another `src/` module, or a bare name that package.json lists in
 *   `dependencies` (none today), the built-in or package resolving under `<modulesRoot>/node_modules/`.
 *   A devDependency (`typescript/unstable/sync` spawns a run-time path), an undeclared package, and
 *   any other `node_modules` are refused;
 * - a URL specifier (`data:`, `file:`, `http(s):`, `blob:`, any scheme but `node:`): refused by its
 *   text, whatever the checker resolves it to (review G-seam-4);
 * - anywhere else (`examples/`, `test/`, any relay outside `src/`), or unresolved (a URL, a query,
 *   a percent-escape, a backslash path, a case the file system refuses): refused, because
 *   production code under `src/` must not depend on anything outside it, and an import the
 *   compiler cannot resolve may still be one the runtime can.
 *
 * A relay file outside `src/` that `src/` never imports is not production code and is out of
 * scope (C16 › Entropy and keys).
 *
 * The mint (`src/net/test-hooks-v2.ts`: `mintPolicy`, `mintProductionPolicy`, `attachTestHooks`;
 * review S-seam-1) is judged by name as well as by edge, since an allowed importer could otherwise
 * pass it on with one `export { mintPolicy }` and no new edge: each importer may import only the names
 * `MINT_NAMES` gives it (no default or namespace import), only the read-only facade and the test seam
 * may re-export any, and everywhere else an imported name may appear only as the callee of a call. A
 * wrapper that calls it and is itself exported is left to code review, and test/barrel.test.ts catches
 * any mint value that reaches a barrel by identity.
 *
 * The file system, not the compiler's program, says what is under `src/` (review S-seam-2): a file
 * the program never loads (a `.js` relay beside a `.d.ts`, which the checker resolves to the
 * declaration) is never judged, so any file under `src/` that is not `.ts` or `.d.ts` is refused (the
 * conformance tools' `.json` data excepted), and so is a `.ts` file on disk the program did not judge.
 *
 * Every file under `src/` is also scanned, as an AST, for the loaders whose specifier is a run-time
 * value and so beyond resolution: a dynamic `import(..)` call, and any identifier named
 * `createRequire`, `getBuiltinModule` (`process.getBuiltinModule`), `require`, `eval` or
 * `Function` (the constructor). A comment or a string that merely quotes one is not a node and
 * passes. Outside `src/conformance/` (whose generator runs git), so is any import of a built-in
 * that loads and runs a module or source text named by a run-time value (review S-seam-3):
 * `worker_threads` (a Worker on a file URL), `child_process` (fork or spawn of `process.execPath`),
 * `vm`, `module` (`register`), and by the same rule `cluster` (`setupPrimary`'s `exec`), `inspector`
 * (`Runtime.evaluate`), `repl` and `test` (`run({ files })`, review G-seam-2), each with or without
 * `node:`. An ambient `declare module` under `src/` is refused unless it names a package in
 * package.json `dependencies`, since it makes any specifier resolve (review G-seam-4).
 *
 * One name check (reviews GRD-3, GRD-4) refuses the loader names (`createRequire`,
 * `getBuiltinModule`, `require`, `eval`, `Function`) everywhere under `src/`, and the methods that
 * start or load code by a path with no import (`process`'s `binding`, `_linkedBinding`, `dlopen`,
 * `execve`, review G-seam-3; `crypto`'s `setEngine`, an engine library by path, review GRD3-1)
 * outside `src/conformance/`. It reads every name a member can be reached
 * by: an identifier anywhere (a property, a shorthand or assignment destructure, an import or a
 * re-export), and a string or no-substitution template literal used as a name (an element access, an
 * object or binding key, a computed key, an import or export name), through any parentheses, `as`,
 * `satisfies`, `<T>` or `!` around it (review GRD3-2). A name not written as a literal (held in a
 * variable, or built at run time) is beyond it.
 *
 * The guard is a static check, not a sandbox: it turns an obvious import or relay of the test seam
 * from shipping code into a gate failure. Code built to evade it (the `Function` constructor reached
 * by a property chain, `globalThis` indexed by a computed string, say) is left to code review (C16).
 */

/** The guard's rules that a positive control can switch off, to show its probe needs that rule. */
export type GuardRule = 'mint-names' | 'mint-calls' | 'files-on-disk' | 'process-loaders' | 'ambient-modules' | 'url-specifiers' | 'node-modules-path' | 'process-methods' | 'src-imports' | 'loader-names';

/** Built-ins that load and run a module or source text by a run-time value, refused outside src/conformance/. */
export const PROCESS_LOADERS: readonly string[] = [
  ...['worker_threads', 'child_process', 'vm', 'module', 'cluster', 'inspector', 'inspector/promises', 'repl'].flatMap((m) => [m, `node:${m}`]),
  // The test runner exists only under `node:` (a bare `test` is an npm package's name).
  'node:test',
  'node:test/reporters',
  // DatabaseSync's loadExtension() loads a native library by path, as process.dlopen does (review GRD3-1).
  'node:sqlite',
];

/**
 * The Node built-ins shipping code (src/ outside src/conformance/) may import: the ones it uses
 * today. An allowlist, since Node keeps adding built-ins; adding one is a reviewed edit (review GRD3-1).
 * PROCESS_LOADERS stays the second layer.
 */
export const SHIPPING_BUILTINS: readonly string[] = ['node:crypto', 'node:dgram', 'node:net'];

/** Methods that start or load code by a path with no import: `process`'s (review G-seam-3) and `crypto`'s `setEngine` (review GRD3-1). */
export const PROCESS_METHODS: readonly string[] = ['binding', '_linkedBinding', 'dlopen', 'execve', 'setEngine'];

/** A URL scheme, `node:` aside: a specifier the runtime may load whatever the checker resolves it to. */
const URL_SCHEME = /^[a-z][a-z0-9+.-]*:/i;

/** A bare specifier: a package name or a `node:` built-in, never a relative, absolute or URL one. */
function isBare(spec: string): boolean {
  if (spec.startsWith('node:')) return true;
  return !/^[./\\]/.test(spec) && !URL_SCHEME.test(spec);
}

/** `<modulesRoot>/package.json`'s runtime `dependencies`: the only packages shipping code may import. */
function dependencies(modulesRoot: string): string[] {
  const path = join(modulesRoot, 'package.json');
  if (!existsSync(path)) throw new Error(`no package.json at ${modulesRoot}`);
  const pkg = JSON.parse(readFileSync(path, 'utf8')) as { dependencies?: Record<string, string> };
  return Object.keys(pkg.dependencies ?? {});
}

/** A bare specifier's package: `@scope/name` or `name`, without a subpath. */
function packageOf(spec: string): string {
  const parts = spec.split('/');
  return spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]!;
}

/** Identifiers that name a dynamic loader, refused wherever they occur as a node. */
const LOADERS = new Set(['createRequire', 'getBuiltinModule', 'require', 'eval', 'Function']);

export interface GuardReport {
  /** Files under src/ that were judged. */
  files: string[];
  /** Each refused edge or construct, as `file: reason`. */
  violations: string[];
  /** Resolved edges into the guarded modules that were allowed, as `from -> to`. */
  allowedGuardedEdges: string[];
  /** Resolved edges out of src/ that `OUTSIDE_EDGES` allows, as `from -> to`. */
  allowedOutsideEdges: string[];
}

/**
 * The only edges from `src/` to a module outside it that are allowed, each named exactly: the
 * vector generator (a build tool that never ships, C8 erratum C-E33) imports the reference games,
 * which live in `examples/` (PLAN §3.1): the arena's, and tic-tac-toe for the async log's vectors
 * (async-log.md §6). Any other edge out of `src/` is refused.
 */
const OUTSIDE_EDGES: Record<string, readonly string[]> = {
  'src/conformance/gen/categories/arena.ts': ['examples/arena-lockstep.ts', 'examples/arena-replicated.ts', 'examples/tictactoe.ts'],
};

/** The mint and attach half of the v2 test hooks (review S-seam-1). */
const MINT = 'src/net/test-hooks-v2.ts';

/**
 * Who may import the mint, and which of its names. The shipping importers name only what they need:
 * the production builder its hard-coded mint, the endpoints that pass hooks on the attach.
 */
const MINT_NAMES: Record<string, readonly string[]> = {
  'src/net/test-hooks-read-v2.ts': ['deepFreeze', 'isMintedPolicy', 'testHooksOf', 'TestHooks'],
  'src/net/policy-v2.ts': ['mintProductionPolicy'],
  'src/net/server-v2.ts': ['attachTestHooks'],
  'src/net/reliable-v2.ts': ['attachTestHooks'],
  'src/net/reference-policy-v2.ts': ['mintPolicy'],
  'src/conformance/oracle/handshake-v2.ts': ['attachTestHooks'],
  'src/security/test-seam.ts': ['attachTestHooks', 'testHooksOf', 'TestHooks'],
};

/** The only modules that may re-export a name of the mint: the read-only facade, and the test seam. */
const MINT_RELAYS = ['src/net/test-hooks-read-v2.ts', 'src/security/test-seam.ts'];

const GUARDED: Record<string, readonly string[]> = {
  'src/security/test-seam.ts': [],
  'src/security/token-issue.ts': ['src/security/token.ts', 'src/security/test-seam.ts'],
  // The C9v2 handshake trace's engine (0x28): C7v2 pins a reference policy and the keys in the
  // trace header. A conformance tool, never re-exported by a barrel (test/barrel.test.ts).
  'src/net/reference-policy-v2.ts': ['src/security/test-seam.ts', 'src/conformance/oracle/handshake-v2.ts'],
  'src/net/null-scheduler-v2.ts': ['src/security/test-seam.ts', 'src/net/reliable-v2.ts'],
  [MINT]: Object.keys(MINT_NAMES),
};

/** A path in one comparable form: forward slashes, and lower case where the file system ignores case. */
function canonical(path: string): string {
  const p = path.replace(/\\/g, '/');
  return process.platform === 'win32' || process.platform === 'darwin' ? p.toLowerCase() : p;
}

/**
 * A literal's text, when it is a string or a no-substitution template, through any parentheses, `as`,
 * `satisfies`, `<T>` assertion or `!` around it, as the compiler's skipOuterExpressions (review GRD3-2).
 */
function literalText(n: Node | undefined): string | undefined {
  let e = n;
  while (e !== undefined && (is.isParenthesizedExpression(e) || is.isAsExpression(e) || is.isSatisfiesExpression(e) || is.isTypeAssertion(e) || is.isNonNullExpression(e))) e = e.expression;
  return e !== undefined && (is.isStringLiteral(e) || is.isNoSubstitutionTemplateLiteral(e)) ? e.text : undefined;
}

/**
 * The name `n` reaches a member or a binding by, if it is one (reviews GRD-3, GRD-4): any identifier,
 * and a literal used as a name (an element access's argument, a computed key, an object or binding
 * key, an import or export name). A literal anywhere else is a string, and passes.
 */
function nameAt(n: Node): { text: string; literal: boolean } | undefined {
  if (is.isIdentifier(n)) return { text: n.text, literal: false };
  let text: string | undefined;
  if (is.isElementAccessExpression(n)) text = literalText(n.argumentExpression);
  else if (is.isComputedPropertyName(n)) text = literalText(n.expression);
  else if (is.isPropertyAssignment(n)) text = literalText(n.name);
  else if (is.isBindingElement(n)) text = literalText(n.propertyName);
  else if (is.isImportSpecifier(n) || is.isExportSpecifier(n)) text = literalText(n.propertyName) ?? literalText(n.name);
  return text === undefined ? undefined : { text, literal: true };
}

/**
 * Judges every file under `<root>/src/`; `root` holds the tsconfig.json to load. `off` switches rules
 * off, for the positive controls only. `modulesRoot` holds the package.json and the node_modules/ the
 * tree's packages resolve under: the root itself, or for a fixture copy the real tree it borrows them
 * from (reviews GRD-2, GRD-5: one explicit directory, never every ancestor's).
 */
export function guardSeam(root: string, off: ReadonlySet<GuardRule> = new Set(), modulesRoot: string = root): GuardReport {
  const base = canonical(root).replace(/\/$/, '') + '/';
  const rel = (p: string) => (canonical(p).startsWith(base) ? canonical(p).slice(base.length) : canonical(p));
  const guarded = new Map(Object.entries(GUARDED).map(([k, v]) => [canonical(k), v.map(canonical)]));
  const outside = new Map(Object.entries(OUTSIDE_EDGES).map(([k, v]) => [canonical(k), v.map(canonical)]));
  const mint = canonical(MINT);
  const mintNames = new Map(Object.entries(MINT_NAMES).map(([k, v]) => [canonical(k), v]));
  const mintRelays = MINT_RELAYS.map(canonical);
  const modules = canonical(join(modulesRoot, 'node_modules')).replace(/\/$/, '') + '/';
  const packages = dependencies(modulesRoot);
  const api = new API({ cwd: root });
  try {
    const project = api.updateSnapshot({ openProjects: [`${root}/tsconfig.json`] }).getProjects()[0];
    if (project === undefined) throw new Error(`no project at ${root}/tsconfig.json`);
    const report: GuardReport = { files: [], violations: [], allowedGuardedEdges: [], allowedOutsideEdges: [] };
    for (const name of project.program.getSourceFileNames()) {
      const from = rel(name);
      if (!from.startsWith('src/')) continue;
      const sf = project.program.getSourceFile(name);
      if (sf === undefined) throw new Error(`no source file for ${name}`);
      report.files.push(from);
      /** Judges one module specifier's edge, and returns where it resolved. */
      const judge = (spec: { text: string }, node: Node): string | undefined => {
        // The literal's text is its cooked value, so an escape spells the same name.
        if (!off.has('process-loaders') && PROCESS_LOADERS.includes(spec.text) && !from.startsWith('src/conformance/')) {
          report.violations.push(`${from}: imports ${spec.text}, which loads modules by a run-time path`);
          return undefined;
        }
        if (!off.has('url-specifiers') && URL_SCHEME.test(spec.text) && !spec.text.startsWith('node:')) {
          report.violations.push(`${from}: '${spec.text.slice(0, 40)}' is a URL specifier`);
          return undefined;
        }
        const declaration = project.checker.getSymbolAtLocation(node)?.declarations?.[0];
        const target = declaration?.path;
        if (declaration === undefined || target === undefined) {
          report.violations.push(`${from}: '${spec.text}' does not resolve`);
          return undefined;
        }
        const to = rel(target);
        // Only <modulesRoot>/node_modules/ counts, and never for a file under the root itself unless it is the
        // root's own node_modules/ (the guard's fixtures live inside the real tree's node_modules/.cache).
        const underRoot = canonical(target).startsWith(base);
        const inOwnModules = underRoot ? to.startsWith('node_modules/') && canonical(target).startsWith(modules) : canonical(target).startsWith(modules);
        if (!off.has('src-imports') && !from.startsWith('src/conformance/')) {
          const builtin = SHIPPING_BUILTINS.includes(spec.text) && inOwnModules;
          const local = to.startsWith('src/');
          const dependency = isBare(spec.text) && !spec.text.startsWith('node:') && packages.includes(packageOf(spec.text)) && inOwnModules;
          if (!builtin && !local && !dependency) {
            report.violations.push(`${from}: imports '${spec.text.slice(0, 40)}' (${to}): shipping code imports only Node built-ins, src/ modules and package.json dependencies`);
            return undefined;
          }
        }
        // An ambient module declaration makes a specifier resolve that no file answers: only a package's own types may.
        if (!off.has('ambient-modules') && declaration.kind !== SyntaxKind.SourceFile && !inOwnModules) {
          report.violations.push(`${from}: '${spec.text.slice(0, 40)}' resolves to an ambient declaration in ${to}`);
          return undefined;
        }
        if (!off.has('node-modules-path') && (to.startsWith('node_modules/') || to.includes('/node_modules/')) && !(inOwnModules && isBare(spec.text))) {
          report.violations.push(`${from}: imports ${to}, a node_modules file reached by a path`);
          return undefined;
        }
        if (to.startsWith('src/conformance/') && !from.startsWith('src/conformance/')) {
          report.violations.push(`${from}: imports ${to}, a conformance tool`);
          return to;
        }
        const allowed = guarded.get(to);
        if (allowed !== undefined) {
          if (allowed.includes(from)) report.allowedGuardedEdges.push(`${from} -> ${to}`);
          else report.violations.push(`${from}: imports ${to}`);
        } else if (!to.startsWith('src/') && !to.startsWith('node_modules/') && !to.includes('/node_modules/')) {
          if (outside.get(from)?.includes(to) === true) report.allowedOutsideEdges.push(`${from} -> ${to}`);
          else report.violations.push(`${from}: imports ${to}, outside src/`);
        }
        return to;
      };
      // The mint's names: which this file may import, and the local bindings they take here.
      const allowedNames = mintNames.get(from) ?? [];
      const mintLocals = new Set<string>();
      const nameRule = !off.has('mint-names');
      const visit = (n: Node): undefined => {
        if (is.isImportDeclaration(n) && n.moduleSpecifier !== undefined && is.isStringLiteral(n.moduleSpecifier)) {
          const to = judge(n.moduleSpecifier, n.moduleSpecifier);
          const clause = n.importClause;
          if (to === mint && clause !== undefined) {
            if (clause.name !== undefined && nameRule) report.violations.push(`${from}: a default import of ${MINT}`);
            const bindings = clause.namedBindings;
            if (bindings !== undefined && is.isNamespaceImport(bindings)) {
              if (nameRule) report.violations.push(`${from}: imports all of ${MINT} as a namespace`);
              mintLocals.add(bindings.name.text);
            } else if (bindings !== undefined && is.isNamedImports(bindings)) {
              for (const e of bindings.elements) {
                const name = (e.propertyName ?? e.name).text;
                if (nameRule && !allowedNames.includes(name)) report.violations.push(`${from}: imports ${name} from ${MINT}`);
                mintLocals.add(e.name.text);
              }
            }
          }
        } else if (is.isExportDeclaration(n) && n.moduleSpecifier !== undefined && is.isStringLiteral(n.moduleSpecifier)) {
          const to = judge(n.moduleSpecifier, n.moduleSpecifier);
          if (to === mint && nameRule) {
            const clause = n.exportClause;
            if (clause === undefined || is.isNamespaceExport(clause)) {
              report.violations.push(`${from}: re-exports all of ${MINT}`);
            } else if (is.isNamedExports(clause)) {
              for (const e of clause.elements) {
                const name = (e.propertyName ?? e.name).text;
                if (!mintRelays.includes(from) || !allowedNames.includes(name)) report.violations.push(`${from}: re-exports ${name} from ${MINT}`);
              }
            }
          }
        } else if (is.isImportEqualsDeclaration(n) && is.isExternalModuleReference(n.moduleReference) && is.isStringLiteral(n.moduleReference.expression)) {
          judge(n.moduleReference.expression, n.moduleReference.expression);
        } else if (is.isImportTypeNode(n) && is.isLiteralTypeNode(n.argument) && is.isStringLiteral(n.argument.literal)) {
          judge(n.argument.literal, n.argument.literal);
        } else if (is.isModuleDeclaration(n) && is.isStringLiteral(n.name)) {
          const name = n.name.text;
          const known = isBare(name) && !name.startsWith('node:') && packages.includes(packageOf(name));
          if (!off.has('ambient-modules') && !known) report.violations.push(`${from}: declares the ambient module '${name.slice(0, 40)}'`);
        } else if (is.isCallExpression(n) && n.expression.kind === SyntaxKind.ImportKeyword) {
          report.violations.push(`${from}: a dynamic import()`);
        }
        // The one name check: every name a member can be reached by.
        const name = nameAt(n);
        if (name !== undefined) {
          if (!off.has('loader-names') && LOADERS.has(name.text)) report.violations.push(`${from}: names the loader ${name.text}${name.literal ? ' (as a literal)' : ''}`);
          if (!off.has('process-methods') && !from.startsWith('src/conformance/') && PROCESS_METHODS.includes(name.text)) {
            report.violations.push(`${from}: names ${name.text}${name.literal ? ' (as a literal)' : ''}, which starts or loads code by a path`);
          }
        }
        n.forEachChild(visit);
        return undefined;
      };
      visit(sf);
      // An imported name of the mint anywhere but as a call's callee (an `export { name }`, an alias, a
      // value passed on) is a relay. The facade's and the seam's re-exports are the allowed relays.
      if (mintLocals.size > 0 && !off.has('mint-calls') && !mintRelays.includes(from)) {
        const uses = (n: Node): undefined => {
          if (is.isIdentifier(n) && mintLocals.has(n.text)) {
            const p = n.parent;
            const declared = is.isImportSpecifier(p) || is.isNamespaceImport(p);
            const called = is.isCallExpression(p) && p.expression === n;
            const property = (is.isPropertyAccessExpression(p) || is.isPropertyAssignment(p)) && p.name === n;
            if (!declared && !called && !property) report.violations.push(`${from}: uses ${n.text} from ${MINT} other than as a call`);
          }
          n.forEachChild(uses);
          return undefined;
        };
        uses(sf);
      }
    }
    if (!off.has('files-on-disk')) {
      const judged = new Set(report.files);
      for (const e of readdirSync(join(root, 'src'), { recursive: true, withFileTypes: true })) {
        if (e.isDirectory()) continue;
        const file = rel(join(e.parentPath, e.name));
        if (!e.isFile()) report.violations.push(`${file}: not a regular file`);
        else if (file.endsWith('.ts')) {
          if (!judged.has(file)) report.violations.push(`${file}: under src/ and never judged`);
        } else if (!(file.startsWith('src/conformance/') && file.endsWith('.json'))) {
          report.violations.push(`${file}: not a .ts or .d.ts file`);
        }
      }
    }
    return report;
  } finally {
    api.close();
  }
}
