<?php
namespace SecAuditor\Commands;

use Illuminate\Console\Command;

class ReportCommand extends Command
{
    protected $signature = 'sec-audit:report {--file=}';
    protected $description = 'Display a human-friendly report of last scan';

    public function handle()
    {
        $file = $this->option('file') ?: storage_path('app/sec-audit-report.json');
        if (!file_exists($file)) {
            $this->error('Report not found: '.$file);
            return 1;
        }
        $issues = json_decode(file_get_contents($file), true);
        if (empty($issues)) {
            $this->info('No issues found.');
            return 0;
        }
        $rows = [];
        foreach ($issues as $i) {
            $rows[] = [$i['rule'],$i['file'], (isset($i['message']) ? $i['message'] : '')];
        }
        $this->table(['rule','file','message'], $rows);
        return 0;
    }
}
