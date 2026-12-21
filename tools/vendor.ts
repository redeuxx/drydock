// Copies the pinned htmx build and the typefaces into the Python package's static directory.
// npm ci has already checked every file against the integrity hashes in package-lock.json.
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const source = join(root, "node_modules", "htmx.org");
const target = join(root, "src", "drydock", "static", "vendor", "htmx");
const expectedVersion = "4.0.0";

const manifest = JSON.parse(readFileSync(join(source, "package.json"), "utf8")) as {
  version: string;
};
if (manifest.version !== expectedVersion) {
  throw new Error(`htmx.org ${manifest.version} is installed; drydock pins ${expectedVersion}.`);
}

const files = ["htmx.min.js", "ext/hx-csp.min.js"];
for (const file of files) {
  const destination = join(target, file);
  mkdirSync(dirname(destination), { recursive: true });
  copyFileSync(join(source, "dist", file), destination);
}
console.log(`vendored htmx ${manifest.version}: ${files.join(", ")}`);

// FONTS
//
// Atkinson Hyperlegible Next and Mono (SIL Open Font License, whose text ships with them),
// as variable woff2 files; frontend/app.css names them.
const fonts = join(root, "src", "drydock", "static", "vendor", "fonts");
mkdirSync(fonts, { recursive: true });
for (const font of ["atkinson-hyperlegible-next", "atkinson-hyperlegible-mono"]) {
  const pkg = join(root, "node_modules", "@fontsource-variable", font);
  for (const subset of ["latin", "latin-ext"]) {
    const file = `${font}-${subset}-wght-normal.woff2`;
    copyFileSync(join(pkg, "files", file), join(fonts, file));
  }
  copyFileSync(join(pkg, "LICENSE"), join(fonts, `${font}-LICENSE.txt`));
}

// The about page lists these; nothing else reads the file.
const versions: Record<string, string> = {};
for (const name of ["htmx.org", "tailwindcss", "daisyui"]) {
  const pkg = JSON.parse(readFileSync(join(root, "node_modules", name, "package.json"), "utf8")) as {
    version: string;
  };
  versions[name] = pkg.version;
}
writeFileSync(join(root, "src", "drydock", "static", "vendor", "versions.json"), JSON.stringify(versions));
