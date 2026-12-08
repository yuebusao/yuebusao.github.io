(function () {
    'use strict';

    // 1. Dark / Light theme toggle
    var webStyleEl = document.getElementById('web_style');
    var defaultStyle = webStyleEl ? webStyleEl.value : 'black';
    var toggleBtn = document.getElementById('theme-toggle');

    function getStoredStyle() {
        try {
            return localStorage.getItem('style');
        } catch (e) {
            return null;
        }
    }

    function setStoredStyle(val) {
        try {
            localStorage.setItem('style', val);
        } catch (e) {}
    }

    function applyStyle(style) {
        var isLight = style === 'white';
        document.documentElement.classList.toggle('light-mode', isLight);
        document.body.classList.toggle('bg_while', isLight);
    }

    var currentStyle = getStoredStyle() || defaultStyle;
    setStoredStyle(currentStyle);
    applyStyle(currentStyle);

    if (toggleBtn) {
        toggleBtn.addEventListener('click', function () {
            var isLight = document.documentElement.classList.contains('light-mode');
            var nextStyle = isLight ? 'black' : 'white';
            setStoredStyle(nextStyle);
            applyStyle(nextStyle);
        });
    }

    // 2. Optional Valine comments
    var valineContainer = document.getElementById('vcomments');
    var valineAppId = document.getElementById('valine_appid');
    var valineAppKey = document.getElementById('valine_appKey');
    if (valineContainer && typeof window.Valine === 'function' && valineAppId && valineAppKey && valineAppId.value && valineAppKey.value) {
        new window.Valine({
            el: '#vcomments',
            appId: valineAppId.value,
            appKey: valineAppKey.value,
            placeholder: '写下你的想法…',
            avatar: 'wavatar'
        });
    }

    // 3. Minimal Copy button on code blocks
    function initCodeCopy() {
        var blocks = document.querySelectorAll('.post-content pre');
        blocks.forEach(function (pre) {
            if (pre.querySelector('.code-copy-btn')) return;
            var codeEl = pre.querySelector('code');
            if (!codeEl) return;

            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'code-copy-btn';
            btn.textContent = 'Copy';
            btn.setAttribute('aria-label', '复制代码');

            btn.addEventListener('click', function () {
                var clone = codeEl.cloneNode(true);
                clone.querySelectorAll('.line-numbers-rows').forEach(function (el) { el.remove(); });
                var text = clone.textContent || '';

                function done() {
                    btn.textContent = 'Copied';
                    btn.classList.add('copied');
                    setTimeout(function () {
                        btn.textContent = 'Copy';
                        btn.classList.remove('copied');
                    }, 1500);
                }

                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(done).catch(function () {
                        fallbackCopy(text, done);
                    });
                } else {
                    fallbackCopy(text, done);
                }
            });

            pre.appendChild(btn);
        });
    }

    function fallbackCopy(text, cb) {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
            document.execCommand('copy');
            if (cb) cb();
        } catch (e) {}
        document.body.removeChild(ta);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initCodeCopy);
    } else {
        initCodeCopy();
    }
})();
