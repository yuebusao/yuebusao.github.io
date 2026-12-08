(function () {
    'use strict';

    // 1. Dark / Light theme toggle (compatible with original localStorage 'style': 'black' | 'white')
    var webStyleEl = document.getElementById('web_style');
    var defaultStyle = webStyleEl ? webStyleEl.value : 'black';
    var toggleEl = document.getElementById('update_style');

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
        if (toggleEl) {
            toggleEl.checked = !isLight;
        }
    }

    var currentStyle = getStoredStyle() || defaultStyle;
    setStoredStyle(currentStyle);
    applyStyle(currentStyle);

    if (toggleEl) {
        toggleEl.addEventListener('change', function () {
            var nextStyle = toggleEl.checked ? 'black' : 'white';
            setStoredStyle(nextStyle);
            applyStyle(nextStyle);
        });
    }

    // 2. Optional Valine comments (only when enabled & configured)
    var valineContainer = document.getElementById('vcomments');
    var valineAppId = document.getElementById('valine_appid');
    var valineAppKey = document.getElementById('valine_appKey');
    if (valineContainer && typeof window.Valine === 'function' && valineAppId && valineAppKey && valineAppId.value && valineAppKey.value) {
        new window.Valine({
            el: '#vcomments',
            appId: valineAppId.value,
            appKey: valineAppKey.value,
            placeholder: '有什么想说的吗？',
            avatar: 'wavatar'
        });
    }

    // 3. One-click Copy button on code blocks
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
                var lineNums = clone.querySelectorAll('.line-numbers-rows');
                lineNums.forEach(function (el) { el.remove(); });
                var text = clone.textContent || '';

                function onCopied() {
                    btn.textContent = 'Copied!';
                    btn.classList.add('copied');
                    setTimeout(function () {
                        btn.textContent = 'Copy';
                        btn.classList.remove('copied');
                    }, 1600);
                }

                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(onCopied).catch(function () {
                        fallbackCopy(text, onCopied);
                    });
                } else {
                    fallbackCopy(text, onCopied);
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

    // 4. Reading progress bar & Back-to-Top button
    var progressBar = document.getElementById('reading-progress');
    var backToTop = document.getElementById('back-to-top');

    function onScroll() {
        var scrollTop = window.scrollY || document.documentElement.scrollTop || 0;
        if (progressBar) {
            var docHeight = document.documentElement.scrollHeight - window.innerHeight;
            var pct = docHeight > 0 ? Math.min(100, Math.max(0, (scrollTop / docHeight) * 100)) : 0;
            progressBar.style.width = pct + '%';
        }
        if (backToTop) {
            backToTop.classList.toggle('visible', scrollTop > 320);
        }
    }

    window.addEventListener('scroll', onScroll, { passive: true });
    if (backToTop) {
        backToTop.addEventListener('click', function () {
            window.scrollTo({ top: 0, behavior: 'smooth' });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            initCodeCopy();
            onScroll();
        });
    } else {
        initCodeCopy();
        onScroll();
    }
})();
