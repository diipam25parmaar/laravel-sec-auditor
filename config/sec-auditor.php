<?php
return [
    'scan' => [
        'paths' => [ base_path('app'), base_path('routes'), resource_path('views'), base_path('config') ],
        'ignore' => ['vendor', 'storage', 'node_modules'],
    ],
    'rules' => [
        'csrf_missing_in_forms' => true,
        'unescaped_blade' => true,
        'app_debug_true' => true,
        'app_key_missing' => true,
        'insecure_cookie' => true,
        'raw_sql_with_concat' => true,
        'eval_usage' => true,
        'preg_replace_e' => true,
        'mass_assignment_guard_missing' => true,
    ],
    'report' => [
        'out' => storage_path('app/sec-audit-report.json'),
    ],
];
