<?php
namespace SecAuditor\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Str;

class SuggestCommand extends Command
{
    protected $signature = 'sec-audit:suggest {--file=} {--out=} {--apply}';
    protected $description = 'Generate suggestions and small patches for found issues (does not modify files unless --apply)';

    public function handle()
    {
        $file = $this->option('file') ?: storage_path('app/sec-audit-report.json');
        if (!file_exists($file)) {
            $this->error('Report not found: '.$file);
            return 1;
        }
        $issues = json_decode(file_get_contents($file), true);
        if (empty($issues)) {
            $this->info('No issues to suggest for.');
            return 0;
        }
        $out = $this->option('out') ?: storage_path('app/sec-audit-suggestions.json');
        $suggestions = [];
        foreach ($issues as $i) {
            $s = $this->suggestFor($i);
            if ($s) $suggestions[] = $s;
        }
        file_put_contents($out, json_encode($suggestions, JSON_PRETTY_PRINT));
        $this->info('Suggestions written to: '.$out);
        if ($this->option('apply')) {
            $this->info('Applying safe, non-destructive suggestions (preview only)');
            // currently nothing destructive implemented; future: apply CSRF tokens to blade forms via heuristics
        }
        return 0;
    }

    protected function suggestFor($issue)
    {
        $rule = $issue['rule'];
        $file = $issue['file'];
        $msg = $issue['message'] ?? '';
        $suggest = ['rule'=>$rule,'file'=>$file,'message'=>$msg,'suggestion'=>''];
        switch ($rule) {
            case 'unescaped_blade':
                $suggest['suggestion'] = 'Use escaped {{ $var }} or apply e() helper. Review output encoding.';
                break;
            case 'csrf_missing_in_forms':
                $suggest['suggestion'] = 'Add @csrf inside the form. If the form is JS-only, ensure X-CSRF-TOKEN header is set.';
                break;
            case 'app_debug_true':
                $suggest['suggestion'] = 'Set APP_DEBUG=false in production and ensure error logging is properly configured.';
                break;
            case 'app_key_missing':
                $suggest['suggestion'] = 'Run `php artisan key:generate` to set APP_KEY.';
                break;
            case 'insecure_cookie':
                $suggest['suggestion'] = 'Set SESSION_SECURE_COOKIE=true and use secure, httpOnly cookies in production; set cookie params when creating cookies.';
                break;
            case 'raw_sql_with_concat':
                $suggest['suggestion'] = 'Use parameterized queries or query bindings instead of concatenating variables into SQL.';
                break;
            case 'eval_usage':
                $suggest['suggestion'] = 'Remove use of eval(); use safer alternatives such as proper parsing or functions.';
                break;
            case 'preg_replace_e':
                $suggest['suggestion'] = 'Replace preg_replace with /e modifier with preg_replace_callback or other safer replacements.';
                break;
            case 'mass_assignment_guard_missing':
                $suggest['suggestion'] = 'Add $fillable or $guarded to the model to prevent mass assignment vulnerabilities.';
                break;
            default:
                $suggest['suggestion'] = 'Manual review required.';
        }
        return $suggest;
    }
}
