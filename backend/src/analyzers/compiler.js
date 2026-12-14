import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export function whichBinary(name) {
  const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      const stat = fs.statSync(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      continue;
    }
  }
  return null;
}

export function findWorkingSolc() {
  const artifactsDir = path.join(os.homedir(), '.solc-select', 'artifacts');
  if (fs.existsSync(artifactsDir)) {
    const dirs = fs
      .readdirSync(artifactsDir)
      .filter((d) => d.startsWith('solc-'))
      .sort()
      .reverse();

    for (const dir of dirs) {
      const fullDir = path.join(artifactsDir, dir);
      let files = [];
      try {
        files = fs
          .readdirSync(fullDir)
          .filter((f) => f.startsWith('solc-'))
          .sort()
          .reverse();
      } catch {
        continue;
      }
      for (const file of files) {
        const cand = path.join(fullDir, file);
        try {
          fs.accessSync(cand, fs.constants.X_OK);
          const stdout = execFileSync(cand, ['--version'], {
            encoding: 'utf8',
            timeout: 4000,
            stdio: ['ignore', 'pipe', 'pipe'],
          });
          const match = stdout.match(/Version:\s*([^\s+]+)/);
          return { solcBin: cand, version: match ? match[1] : 'unknown' };
        } catch {
          continue;
        }
      }
    }
  }

  const solcBin = whichBinary('solc');
  if (solcBin) {
    try {
      const fd = fs.openSync(solcBin, 'r');
      const buf = Buffer.alloc(160);
      const bytesRead = fs.readSync(fd, buf, 0, 160, 0);
      fs.closeSync(fd);
      const header = buf.subarray(0, bytesRead).toString('utf8');
      if (header.includes('solc_select') && !fs.existsSync(artifactsDir)) {
        return { solcBin: null, version: null };
      }
      const stdout = execFileSync(solcBin, ['--version'], {
        encoding: 'utf8',
        timeout: 4000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const match = stdout.match(/Version:\s*([^\s+]+)/);
      return { solcBin, version: match ? match[1] : 'unknown' };
    } catch {
      return { solcBin: null, version: null };
    }
  }

  return { solcBin: null, version: null };
}

export function validateSolidityCompilation(sourceCode) {
  if (!sourceCode || !sourceCode.trim()) {
    return {
      compiled: false,
      status: 'compile_failed',
      compiler_version: null,
      errors: ['Source code is empty.'],
      warnings: [],
      message: 'Cannot compile empty Solidity source.',
    };
  }

  const openBraces = (sourceCode.match(/\{/g) || []).length;
  const closeBraces = (sourceCode.match(/\}/g) || []).length;
  if (openBraces !== closeBraces) {
    return {
      compiled: false,
      status: 'compile_failed',
      compiler_version: null,
      errors: ["Unbalanced curly braces '{' and '}' detected in patched Solidity source."],
      warnings: [],
      message: 'Structural syntax check failed: unbalanced braces.',
    };
  }

  const { solcBin, version } = findWorkingSolc();
  if (!solcBin) {
    return {
      compiled: false,
      status: 'compiler_unavailable',
      compiler_version: null,
      errors: [],
      warnings: [
        'No working `solc` compiler binary/artifact is installed in this environment ' +
          '(install via `solc-select install 0.8.20 && solc-select use 0.8.20`).',
      ],
      message:
        'Solidity compilation was not verified because `solc` compiler artifacts are not ' +
        'installed on this host. Only static re-analysis was performed.',
    };
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnora_solc_'));
  const tempFile = path.join(tempDir, 'Contract.sol');
  try {
    fs.writeFileSync(tempFile, sourceCode, 'utf8');
    try {
      execFileSync(solcBin, ['--abi', tempFile], {
        encoding: 'utf8',
        timeout: 15000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return {
        compiled: true,
        status: 'compiled',
        compiler_version: version,
        errors: [],
        warnings: [],
        message: `Compiled cleanly with solc ${version}.`,
      };
    } catch (err) {
      if (err.code === 'ETIMEDOUT') {
        return {
          compiled: false,
          status: 'compile_failed',
          compiler_version: version,
          errors: ['Solidity compilation timed out after 15 seconds.'],
          warnings: [],
          message: 'Compilation timed out.',
        };
      }
      const stderrText = String(err.stderr || '');
      const stderrLines = stderrText
        .split(/\r?\n/)
        .map((ln) => ln.trim())
        .filter(Boolean);
      const warnings = stderrLines.filter((ln) => ln.toLowerCase().includes('warning:'));
      const errors = stderrLines.filter((ln) => ln.toLowerCase().includes('error:'));
      return {
        compiled: false,
        status: 'compile_failed',
        compiler_version: version,
        errors:
          errors.slice(0, 15).length > 0
            ? errors.slice(0, 15)
            : stderrLines.slice(0, 15).length > 0
              ? stderrLines.slice(0, 15)
              : ['solc returned non-zero exit status.'],
        warnings: warnings.slice(0, 10),
        message: `Solidity compilation failed under solc ${version}.`,
      };
    }
  } catch (exc) {
    return {
      compiled: false,
      status: 'compiler_unavailable',
      compiler_version: version,
      errors: [String(exc?.message || exc)],
      warnings: [],
      message: 'Compiler invocation failed unexpectedly.',
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}
