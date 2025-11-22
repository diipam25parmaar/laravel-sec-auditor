# laravel-sec-auditor

Static security auditor for Laravel 8 → 11 (frontend + backend).

## Features
- Scans PHP, Blade templates, routes and config for common issues:
  - Missing CSRF tokens in forms (heuristic)
  - Unescaped Blade outputs (`{!! ... !!}`)
  - APP_DEBUG=true in .env
  - Missing APP_KEY
  - Insecure cookie usage
  - Raw SQL concatenation
  - eval() usage and preg_replace /e
  - Mass assignment potential issues
- Generates human-readable reports and suggestions
- Command-line tools: `sec-audit:scan`, `sec-audit:report`, `sec-audit:suggest`

## Quick start
1. Place package at `packages/your-vendor/laravel-sec-auditor` or use composer path repo.
2. `composer require your-vendor/laravel-sec-auditor:@dev`
3. `php artisan vendor:publish --provider="SecAuditor\SecAuditorServiceProvider" --tag=config`
4. Run a scan:
   ```
   php artisan sec-audit:scan
   php artisan sec-audit:report
   php artisan sec-audit:suggest --file=storage/app/sec-audit-report.json --out=storage/app/sec-audit-suggestions.json
   ```
