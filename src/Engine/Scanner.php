<?php
namespace SecAuditor\Engine;

use Illuminate\Filesystem\Filesystem;

class Scanner
{
    protected $basePath;
    protected $files;
    protected $issues = [];

    public function __construct($basePath, Filesystem $files)
    {
        $this->basePath = $basePath;
        $this->files = $files;
    }

    public function scan(array $paths = [], array $options = [])
    {
        $paths = $paths ?: config('sec-auditor.scan.paths', [$this->basePath . '/app']);
        foreach ($paths as $p) {
            $this->scanPath($p);
        }
        // config checks
        $this->checkEnvFile();
        return $this->issues;
    }

    protected function scanPath($path)
    {
        if (!is_dir($path)) return;
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($path));
        foreach ($it as $file) {
            if ($file->isDir()) continue;
            $fn = $file->getPathname();
            if ($this->shouldIgnore($fn)) continue;
            $ext = pathinfo($fn, PATHINFO_EXTENSION);
            if (in_array($ext, ['php','blade.php','env','env.example','js','vue','ts'])) {
                $this->scanFile($fn);
            }
        }
    }

    protected function shouldIgnore($file)
    {
        $ignore = config('sec-auditor.scan.ignore', ['vendor','storage','node_modules']);
        foreach ($ignore as $ig) {
            if (strpos($file, DIRECTORY_SEPARATOR . $ig . DIRECTORY_SEPARATOR) !== false) return true;
        }
        return false;
    }

    protected function scanFile($file)
    {
        $content = @file_get_contents($file);
        if ($content === false) return;
        $lower = strtolower($file);
        // blade templates detection
        if (strpos($lower, '.blade.php') !== false) {
            $this->checkBlade($file, $content);
        } elseif (strpos($lower, '.env') !== false) {
            // handled by checkEnvFile
        } else {
            $this->checkPhpFile($file, $content);
        }
    }

    protected function checkBlade($file, $content)
    {
        // unescaped blade {!! $var !!}
        if (preg_match_all('/{!!\s*\$[A-Za-z0-9_\->\[\]\'"\s\$]*!!}/', $content, $m)) {
            foreach ($m[0] as $match) {
                $this->addIssue('unescaped_blade', $file, 'Found unescaped Blade echo: ' . trim($match));
            }
        }
        // forms without csrf_field or @csrf
        if (preg_match_all('/<form[^>]*>/i', $content, $forms)) {
            foreach ($forms[0] as $form) {
                // naive: check if nearby content has @csrf or csrf_field()
                $slice = substr($content, strpos($content, $form), 500);
                if (stripos($slice, '@csrf') === false && stripos($slice, 'csrf_field') === false) {
                    $this->addIssue('csrf_missing_in_forms', $file, 'Form tag without @csrf or csrf_field detected (heuristic)');
                }
            }
        }
    }

    protected function checkPhpFile($file, $content)
    {
        // raw SQL concatenation: DB::select("...".$var) or DB::select("... $var ...")
        if (preg_match_all('/DB::(?:select|statement|insert|update|delete)\s*\(\s*(['\"]).*\1\s*\.?\s*\$\w+/s', $content, $m)) {
            foreach ($m[0] as $match) {
                $this->addIssue('raw_sql_with_concat', $file, 'Possible raw SQL with variable concatenation: ' . $this->short($match));
            }
        }
        // eval usage
        if (stripos($content, 'eval(') !== false) {
            $this->addIssue('eval_usage', $file, 'Usage of eval() detected');
        }
        // preg_replace /e (deprecated but dangerous)
        if (preg_match('/preg_replace\s*\(\s*['\"].*\\/e['\"]/', $content)) {
            $this->addIssue('preg_replace_e', $file, 'preg_replace with /e modifier detected (dangerous)');
        }
        // mass assignment guard: look for Model::create without fillable or guarded check (naive)
        if (preg_match('/->create\s*\(\s*\$request->all\(\)\s*\)/', $content)) {
            $this->addIssue('mass_assignment_guard_missing', $file, 'Model::create($request->all()) usage detected — ensure $fillable or guarded is set');
        }
        // cookie without secure flag (setcookie or cookie() helper)
        if (preg_match('/cookie\s*\(\s*['\"]\w+['\"]\s*,\s*[^,]+\)/i', $content)) {
            // can't detect options easily — report as heuristic
            $this->addIssue('insecure_cookie', $file, 'cookie() helper detected — ensure secure and httpOnly flags are set in production');
        }
    }

    protected function checkEnvFile()
    {
        $envPath = $this->basePath . DIRECTORY_SEPARATOR . '.env';
        if (!file_exists($envPath)) return;
        $content = @file_get_contents($envPath);
        if ($content === false) return;
        if (preg_match('/APP_DEBUG\s*=\s*true/i', $content)) {
            $this->addIssue('app_debug_true', $envPath, 'APP_DEBUG is true — set to false in production');
        }
        if (!preg_match('/APP_KEY\s*=\s*.+/', $content)) {
            $this->addIssue('app_key_missing', $envPath, 'APP_KEY is missing or empty — generate with php artisan key:generate');
        }
        if (!preg_match('/SESSION_SECURE_COOKIE\s*=\s*true/i', $content)) {
            $this->addIssue('insecure_cookie', $envPath, 'SESSION_SECURE_COOKIE is not true — ensure cookies are secure in production');
        }
    }

    protected function addIssue($code, $file, $message)
    {
        $this->issues[] = ['rule'=>$code,'file'=>$file,'message'=>$message];
    }

    protected function short($s, $len=200)
    {
        return strlen($s) > $len ? substr($s,0,$len).'...' : $s;
    }
}
