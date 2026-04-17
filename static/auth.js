/**
 * WordPress Security Audit - Authentication Module
 * Provides client-side auth gating and automatic token injection for all API calls.
 * Include this script BEFORE any other scripts on all pages.
 */
(function() {
    'use strict';

    var AUTH_STORAGE_KEY = 'wp_audit_token';

    // --- Save original fetch and XHR before patching ---
    var _originalFetch = window.fetch.bind(window);

    // --- Patch window.fetch to inject auth header and detect 401 ---
    window.fetch = function(url, options) {
        options = options || {};

        // Add auth header for API calls (except auth endpoints)
        if (typeof url === 'string' && url.startsWith('/api/') && !url.startsWith('/api/auth/')) {
            if (!options.headers) {
                options.headers = {};
            }
            if (options.headers instanceof Headers) {
                options.headers.set('X-API-Key', sessionStorage.getItem(AUTH_STORAGE_KEY) || '');
            } else {
                options.headers['X-API-Key'] = sessionStorage.getItem(AUTH_STORAGE_KEY) || '';
            }
        }

        // Call original fetch, then check for 401
        return _originalFetch(url, options).then(function(response) {
            if (response.status === 401 && !document.getElementById('authOverlay')) {
                sessionStorage.removeItem(AUTH_STORAGE_KEY);
                createAuthOverlay();
            }
            return response;
        });
    };

    // --- Patch XMLHttpRequest to inject auth header ---
    var _originalXHROpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
        this._authUrl = url;
        return _originalXHROpen.apply(this, arguments);
    };

    var _originalXHRSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function(body) {
        if (this._authUrl && typeof this._authUrl === 'string'
            && this._authUrl.startsWith('/api/') && !this._authUrl.startsWith('/api/auth/')) {
            try {
                this.setRequestHeader('X-API-Key', sessionStorage.getItem(AUTH_STORAGE_KEY) || '');
            } catch(e) { /* ignore if state doesn't allow setting headers */ }
        }
        return _originalXHRSend.call(this, body);
    };

    // --- Auth Overlay (built with safe DOM methods, no innerHTML) ---
    function createAuthOverlay() {
        // Prevent duplicates
        if (document.getElementById('authOverlay')) return;

        var style = document.createElement('style');
        style.textContent = [
            '#authOverlay {',
            '  position:fixed; top:0; left:0; right:0; bottom:0;',
            '  background:rgba(15,23,42,0.97); z-index:99999;',
            '  display:flex; align-items:center; justify-content:center;',
            '  backdrop-filter:blur(8px);',
            '}',
            '.auth-modal {',
            '  background:#1e293b; border:1px solid #334155;',
            '  border-radius:16px; padding:40px; max-width:420px;',
            '  width:90%; text-align:center;',
            '  box-shadow:0 25px 50px rgba(0,0,0,0.5);',
            '}',
            '.auth-modal .auth-icon { font-size:48px; margin-bottom:16px; }',
            '.auth-modal h2 { color:#f1f5f9; margin-bottom:8px; font-size:1.5rem; }',
            '.auth-modal .auth-desc { color:#94a3b8; margin-bottom:20px; font-size:0.95rem; }',
            '.auth-modal input {',
            '  width:100%; padding:14px 16px; background:#0f172a;',
            '  border:1px solid #334155; border-radius:10px;',
            '  color:#f1f5f9; font-size:1rem; margin-bottom:16px;',
            '  outline:none; transition:border-color 0.2s;',
            '}',
            '.auth-modal input:focus { border-color:#3b82f6; }',
            '.auth-modal button {',
            '  width:100%; padding:14px; background:#3b82f6; color:white;',
            '  border:none; border-radius:10px; font-size:1rem;',
            '  font-weight:600; cursor:pointer; transition:background 0.2s;',
            '}',
            '.auth-modal button:hover { background:#2563eb; }',
            '.auth-modal button:disabled { background:#475569; cursor:not-allowed; }',
            '.auth-error { color:#ef4444; display:none; margin-top:12px; font-size:0.9rem; }'
        ].join('\n');
        document.head.appendChild(style);

        // Build overlay DOM safely
        var overlay = document.createElement('div');
        overlay.id = 'authOverlay';

        var modal = document.createElement('div');
        modal.className = 'auth-modal';

        var icon = document.createElement('div');
        icon.className = 'auth-icon';
        icon.textContent = '\uD83D\uDD12';

        var heading = document.createElement('h2');
        heading.textContent = 'Authentication Required';

        var desc = document.createElement('p');
        desc.className = 'auth-desc';
        desc.textContent = 'Enter the API key displayed in the server terminal.';

        var input = document.createElement('input');
        input.type = 'password';
        input.id = 'authTokenInput';
        input.placeholder = 'Paste API key here...';
        input.autocomplete = 'off';

        var btn = document.createElement('button');
        btn.id = 'authSubmitBtn';
        btn.textContent = 'Authenticate';

        var error = document.createElement('p');
        error.id = 'authError';
        error.className = 'auth-error';

        modal.appendChild(icon);
        modal.appendChild(heading);
        modal.appendChild(desc);
        modal.appendChild(input);
        modal.appendChild(btn);
        modal.appendChild(error);
        overlay.appendChild(modal);
        document.body.appendChild(overlay);

        function attemptAuth() {
            var token = input.value.trim();
            if (!token) return;

            btn.disabled = true;
            btn.textContent = 'Verifying...';
            error.style.display = 'none';

            _originalFetch('/api/auth/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ token: token })
            })
            .then(function(resp) { return resp.json(); })
            .then(function(data) {
                if (data.authenticated) {
                    sessionStorage.setItem(AUTH_STORAGE_KEY, token);
                    overlay.remove();
                    // Trigger data reload on the current page
                    if (typeof window.loadJobs === 'function') window.loadJobs();
                    if (typeof window.loadReportData === 'function') window.loadReportData();
                } else {
                    error.textContent = 'Invalid API key. Check the server terminal output.';
                    error.style.display = 'block';
                    input.value = '';
                    input.focus();
                }
            })
            .catch(function() {
                error.textContent = 'Connection error. Is the server running?';
                error.style.display = 'block';
            })
            .finally(function() {
                btn.disabled = false;
                btn.textContent = 'Authenticate';
            });
        }

        btn.addEventListener('click', attemptAuth);
        input.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') attemptAuth();
        });

        setTimeout(function() { input.focus(); }, 100);
    }

    // --- Logout utility (available globally) ---
    window.wpAuditLogout = function() {
        sessionStorage.removeItem(AUTH_STORAGE_KEY);
        createAuthOverlay();
    };

    // --- Initialize: check auth on page load ---
    function init() {
        var token = sessionStorage.getItem(AUTH_STORAGE_KEY);
        if (!token) {
            createAuthOverlay();
            return;
        }

        // Verify existing token is still valid
        _originalFetch('/api/auth/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: token })
        })
        .then(function(resp) { return resp.json(); })
        .then(function(data) {
            if (!data.authenticated) {
                sessionStorage.removeItem(AUTH_STORAGE_KEY);
                createAuthOverlay();
            }
        })
        .catch(function() {
            // Server unreachable - show auth overlay
            createAuthOverlay();
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
