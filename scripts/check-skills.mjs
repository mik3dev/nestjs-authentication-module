#!/usr/bin/env node
// Checks every skills/<name>/ directory: frontmatter, size cap, reference links.
// Messages name the file and the problem only, never file contents.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const MAX_LINES = 150;
const MAX_DESCRIPTION = 1024;

/** Flat `key: value` frontmatter between the first two `---` lines, or null. */
function parseFrontmatter(text) {
  const lines = text.split('\n');
  if (lines[0].trimEnd() !== '---') return null;
  const end = lines.findIndex((l, i) => i > 0 && l.trimEnd() === '---');
  if (end === -1) return null;
  const fields = {};
  for (const line of lines.slice(1, end)) {
    const m = /^([A-Za-z_-]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    let value = m[2].trim();
    const q = value[0];
    if ((q === '"' || q === "'") && value.length >= 2 && value.endsWith(q)) value = value.slice(1, -1);
    fields[m[1]] = value;
  }
  return fields;
}

/** Targets of markdown links `](references/...)`, in order, without `#anchor`. */
function referenceLinks(text) {
  return [...text.matchAll(/\]\((references\/[^)\s#]+)(?:#[^)\s]*)?\)/g)].map((m) => m[1]);
}

/** @param {string} dir a skill directory @returns {string[]} errors (empty = ok) */
export function checkSkillDir(dir) {
  const name = basename(dir);
  const skillPath = join(dir, 'SKILL.md');
  if (!existsSync(skillPath)) return [`${name}: SKILL.md is missing`];
  const text = readFileSync(skillPath, 'utf8');
  const errors = [];

  const fm = parseFrontmatter(text);
  if (!fm) {
    errors.push(`${name}/SKILL.md: missing or unclosed frontmatter`);
  } else {
    if (fm.name !== name) errors.push(`${name}/SKILL.md: frontmatter name does not match the directory`);
    if (!fm.description) errors.push(`${name}/SKILL.md: frontmatter description is empty`);
    else if (fm.description.length > MAX_DESCRIPTION) {
      errors.push(`${name}/SKILL.md: description is over ${MAX_DESCRIPTION} characters`);
    }
  }

  const lineCount = text.replace(/\n$/, '').split('\n').length;
  if (lineCount > MAX_LINES) errors.push(`${name}/SKILL.md: ${lineCount} lines, cap is ${MAX_LINES}`);

  const links = referenceLinks(text);
  links.forEach((target, i) => {
    if (!existsSync(join(dir, target))) errors.push(`${name}/SKILL.md: reference link #${i + 1} points to a missing file`);
  });
  const linked = new Set(links);
  const refsDir = join(dir, 'references');
  if (existsSync(refsDir)) {
    for (const f of readdirSync(refsDir).filter((f) => f.endsWith('.md')).sort()) {
      if (!linked.has(`references/${f}`)) errors.push(`${name}/references/${f}: not linked from SKILL.md`);
    }
  }
  return errors;
}

function main() {
  const skillsDir = join(ROOT, 'skills');
  const dirs = existsSync(skillsDir)
    ? readdirSync(skillsDir, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => join(skillsDir, e.name))
        .sort()
    : [];
  if (dirs.length === 0) {
    console.error('check-skills: no skills found');
    process.exit(1);
  }
  const errors = dirs.flatMap(checkSkillDir);
  for (const e of errors) console.error(e);
  if (errors.length > 0) process.exit(1);
  console.log(`skills ok (${dirs.length} skills)`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
