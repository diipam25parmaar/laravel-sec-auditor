<?php
namespace SecAuditor\Commands;

use Illuminate\Console\Command;

class ScanCommand extends Command
{
    protected $signature = 'sec-audit:scan {--paths=} {--out=}';
    protected $description = 'Scan the application for common Laravel security issues (static heuristics)';

    public function handle()
    {
        $this->info('Starting sec-audit scan...');
        $engine = $this->getLaravel()->make('secauditor.engine');
        $paths = $this->option('paths') ? explode(',', $this->option('paths')) : config('sec-auditor.scan.paths');
        $issues = $engine->scan($paths);
        $out = $this->option('out') ?: config('sec-auditor.report.out', storage_path('app/sec-audit-report.json'));
        file_put_contents($out, json_encode($issues, JSON_PRETTY_PRINT));
        $this->info('Scan complete. Issues found: '.count($issues));
        $this->info('Report saved to: '.$out);
        return 0;
    }
}
