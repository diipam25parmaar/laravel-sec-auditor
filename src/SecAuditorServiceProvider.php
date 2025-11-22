<?php
namespace SecAuditor;

use Illuminate\Support\ServiceProvider;
use SecAuditor\Commands\ScanCommand;
use SecAuditor\Commands\ReportCommand;
use SecAuditor\Commands\SuggestCommand;

class SecAuditorServiceProvider extends ServiceProvider
{
    public function boot()
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/sec-auditor.php' => config_path('sec-auditor.php'),
            ], 'config');

            $this->commands([
                ScanCommand::class,
                ReportCommand::class,
                SuggestCommand::class,
            ]);
        }
    }

    public function register()
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/sec-auditor.php', 'sec-auditor');
        $this->app->singleton('secauditor.engine', function($app){
            return new Engine\Scanner(base_path(), $app['files']);
        });
    }
}
