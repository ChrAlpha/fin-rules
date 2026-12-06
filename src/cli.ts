import fs from 'node:fs';
import path from 'node:path';
import { buildDataset } from './build.js';
import {
  checkDiffGuardrail,
  checkDnsLiveness,
  checkUpstreams,
  discoverCtLogs,
  discoverPassive,
  type PassiveDiscoveryResult,
  type UpstreamDiffResult,
} from './maintenance.js';
import { validateWorkspace } from './validate.js';

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function parseShardArg(raw?: string): { shardIndex?: number; shardTotal?: number } {
  if (!raw) return {};
  const match = /^(\d+)\/(\d+)$/.exec(raw.trim());
  if (!match) {
    throw new Error(`Invalid --shard value "${raw}". Expected "<index>/<total>" (e.g. 0/4).`);
  }
  const shardIndex = Number(match[1]);
  const shardTotal = Number(match[2]);
  if (shardTotal < 1 || shardIndex < 0 || shardIndex >= shardTotal) {
    throw new Error(`Invalid --shard bounds "${raw}". Expected 0 <= index < total.`);
  }
  return { shardIndex, shardTotal };
}

function writeOutput(content: string, outPath?: string): void {
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, content, 'utf8');
  } else {
    console.log(content);
  }
}

function formatUpstreamsMarkdown(results: UpstreamDiffResult[]): string {
  const lines: string[] = ['# Upstream Diff Report', ''];
  for (const r of results) {
    if (r.error) {
      lines.push(`- **${r.entity}** (${r.provider}): ERROR — ${r.error}`);
    } else if (r.candidates.length === 0) {
      lines.push(`- **${r.entity}** (${r.provider}): up to date`);
    } else {
      lines.push(`- **${r.entity}** (${r.provider}): ${r.candidates.length} candidate(s)`);
      for (const c of r.candidates) {
        const tag = c.isMarketing ? ' `[marketing]`' : '';
        lines.push(`  - \`${c.domain}\` (${c.type})${tag}`);
      }
    }
  }
  return lines.join('\n') + '\n';
}

function formatPassiveText(results: PassiveDiscoveryResult[]): string {
  const lines: string[] = [];
  for (const r of results) {
    if (r.candidates.length === 0) {
      const waf = r.wafBlocked.length > 0 ? ` [WAF: ${r.wafBlocked.join(', ')}]` : '';
      lines.push(`- ${r.entity}: 0 candidate(s)${waf}`);
    } else {
      lines.push(`- ${r.entity}: ${r.candidates.length} candidate(s)`);
      for (const c of r.candidates) {
        lines.push(`  - ${c.domain} (apex: ${c.apex}, role: ${c.suggestedRole}, signals: ${c.signals.join(', ')})`);
      }
    }
  }
  return lines.join('\n') + (lines.length > 0 ? '\n' : '');
}

async function main(): Promise<void> {
  const command = process.argv[2];
  const args = process.argv.slice(3);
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
      const statePath = getFlagValue(args, '--state');
      const failures = await checkDnsLiveness(rootDir, {
        statePath: statePath ? path.resolve(statePath) : undefined,
      });
      if (failures.length === 0) {
        console.log('DNS check passed: all domains resolved.');
        return;
      }
      console.log(`Found ${failures.length} unresolved domain(s):`);
      for (const f of failures) {
        const status = f.dead ? 'DEAD' : f.transient ? 'TRANSIENT' : `NXDOMAIN(${f.consecutiveNxdomain})`;
        console.log(`- ${f.domain} (${f.entity}): ${f.code} [${status}]`);
      }
      return;
    }

    case 'check-upstream': {
      const format = getFlagValue(args, '--format') ?? 'text';
      const outPath = getFlagValue(args, '--out');
      const results = await checkUpstreams(rootDir);

      if (format === 'json') {
        writeOutput(JSON.stringify(results, null, 2) + '\n', outPath);
      } else if (format === 'markdown') {
        writeOutput(formatUpstreamsMarkdown(results), outPath);
      } else {
        const lines: string[] = [];
        for (const r of results) {
          if (r.error) {
            lines.push(`- ${r.entity}: ERROR (${r.error})`);
          } else if (r.candidates.length === 0) {
            lines.push(`- ${r.entity}: up to date`);
          } else {
            lines.push(`- ${r.entity}: ${r.candidates.length} candidate(s)`);
            for (const c of r.candidates) {
              const tag = c.isMarketing ? ' [marketing]' : '';
              lines.push(`  - ${c.domain} (${c.type})${tag}`);
            }
          }
        }
        writeOutput(lines.join('\n'), outPath);
      }
      return;
    }

    case 'discover-passive': {
      const shard = parseShardArg(getFlagValue(args, '--shard'));
      const category = getFlagValue(args, '--category');
      const entity = getFlagValue(args, '--entity');
      const outPath = getFlagValue(args, '--out');
      const asJson = args.includes('--json');
      const results = await discoverPassive(rootDir, {
        ...shard,
        category,
        entity,
      });
      if (asJson) {
        writeOutput(JSON.stringify(results, null, 2) + '\n', outPath);
      } else {
        writeOutput(formatPassiveText(results), outPath);
      }
      return;
    }

    case 'discover-ct': {
      const shard = parseShardArg(getFlagValue(args, '--shard'));
      const outPath = getFlagValue(args, '--out');
      const results = await discoverCtLogs(rootDir, shard);
      writeOutput(JSON.stringify(results, null, 2) + '\n', outPath);
      return;
    }

    case 'check-diff': {
      const [baselinePath, currentPath] = args;
      if (!baselinePath || !currentPath) {
        console.error('Usage: tsx src/cli.ts check-diff <baseline-index.json> <current-index.json>');
        process.exitCode = 1;
        return;
      }
      const result = checkDiffGuardrail(path.resolve(baselinePath), path.resolve(currentPath));
      if (result.ok) {
        console.log(
          `Diff guardrail passed: ${result.baselineTotal} -> ${result.currentTotal} domains (drop ${result.totalDropPct.toFixed(2)}%).`,
        );
      } else {
        console.error('Diff guardrail failed:');
        for (const v of result.violations) {
          console.error(`- ${v}`);
        }
        process.exitCode = 1;
      }
      return;
    }

    default: {
      console.error(
        'Usage: tsx src/cli.ts <validate|build|check-dns|check-upstream|discover-passive|discover-ct|check-diff>',
      );
      process.exitCode = 1;
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
