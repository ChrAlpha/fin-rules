import path from 'node:path';
import { buildDataset } from './build.js';
import { checkDnsLiveness, checkUpstreams } from './maintenance.js';
import { validateWorkspace } from './validate.js';

async function main(): Promise<void> {
  const command = process.argv[2];
  const rootDir = path.resolve(process.cwd());

  switch (command) {
    case 'validate': {
      const issues = validateWorkspace(rootDir);
      if (issues.length === 0) {
        console.log('Validation passed: 0 issues found.');
        return;
      }
      for (const issue of issues) {
        const loc = issue.filePath ? ` (${path.relative(rootDir, issue.filePath)})` : '';
        console.error(`[${issue.level.toUpperCase()}] ${issue.code}${loc}: ${issue.message}`);
      }
      if (issues.some((i) => i.level === 'error')) {
        process.exitCode = 1;
      }
      return;
    }

    case 'build': {
      const summary = buildDataset(rootDir);
      console.log(
        `Build succeeded: ${summary.entityCount} entities, ${summary.bundleCount} bundles -> ${path.relative(rootDir, summary.outDir)}`,
      );
      return;
    }

    case 'check-dns': {
      const failures = await checkDnsLiveness(rootDir);
      if (failures.length === 0) {
        console.log('DNS check passed: all domains resolved.');
        return;
      }
      console.log(`Found ${failures.length} unresolved domain(s):`);
      for (const f of failures) {
        console.log(`- ${f.domain} (${f.entity}): ${f.code}`);
      }
      return;
    }

    case 'check-upstream': {
      const results = await checkUpstreams(rootDir);
      for (const r of results) {
        if (r.error) {
          console.log(`- ${r.entity}: ERROR (${r.error})`);
        } else if (r.candidates.length === 0) {
          console.log(`- ${r.entity}: up to date`);
        } else {
          console.log(`- ${r.entity}: ${r.candidates.length} candidate(s)`);
          for (const c of r.candidates) {
            console.log(`  - ${c}`);
          }
        }
      }
      return;
    }

    default: {
      console.error('Usage: tsx src/cli.ts <validate|build|check-dns|check-upstream>');
      process.exitCode = 1;
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
