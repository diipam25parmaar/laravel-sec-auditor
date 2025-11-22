# Security Checklist (generated suggestions + manual)

- Ensure APP_DEBUG=false and APP_KEY is set.
- Ensure all forms include CSRF tokens or use proper JS headers.
- Avoid using unescaped Blade outputs. Sanitize or escape user data.
- Prefer parameterized queries and Eloquent/Query Builder over raw concatenated SQL.
- Avoid eval() and deprecated preg_replace /e.
- Add $fillable or $guarded to Eloquent models to prevent mass assignment.
- Ensure cookies are secure and HttpOnly in production.
