(function () {
    'use strict';

    // 1. Dark / Light theme toggle
    var webStyleEl = document.getElementById('web_style');
    var defaultStyle = webStyleEl ? webStyleEl.value : 'black';
    var toggleBtns = document.querySelectorAll('#theme-toggle');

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

    toggleBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
            var isLight = document.documentElement.classList.contains('light-mode');
            var nextStyle = isLight ? 'black' : 'white';
            setStoredStyle(nextStyle);
            applyStyle(nextStyle);
        });
    });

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

    // 3. Wrap code blocks in a clean frame with language label & Copy button
    function initCodeBlocks() {
        var blocks = document.querySelectorAll('.post-content pre');
        blocks.forEach(function (pre) {
            if (pre.parentElement && pre.parentElement.classList.contains('code-frame')) return;
            var codeEl = pre.querySelector('code');
            if (!codeEl) return;

            var lang = pre.getAttribute('data-language') || '';
            if (lang === 'none' || lang === 'fallback') lang = '';

            var frame = document.createElement('div');
            frame.className = 'code-frame';

            var header = document.createElement('div');
            header.className = 'code-header';

            var langSpan = document.createElement('span');
            langSpan.className = 'code-lang-label';
            langSpan.textContent = lang || 'code';
            header.appendChild(langSpan);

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

            header.appendChild(btn);
            pre.parentNode.insertBefore(frame, pre);
            frame.appendChild(header);
            frame.appendChild(pre);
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

    // 4. TOC Scrollspy for long technical articles
    function initTocScrollspy() {
        var tocLinks = Array.prototype.slice.call(document.querySelectorAll('.post-toc-body a.toc-link'));
        if (!tocLinks.length) return;

        var items = tocLinks.map(function (link) {
            var href = link.getAttribute('href') || '';
            var id = decodeURIComponent(href.replace(/^#/, ''));
            var target = id ? document.getElementById(id) : null;
            return { link: link, target: target };
        }).filter(function (x) { return x.target; });

        if (!items.length) return;

        function updateActive() {
            var scrollPos = (window.scrollY || document.documentElement.scrollTop || 0) + 110;
            var current = items[0];
            for (var i = 0; i < items.length; i++) {
                if (items[i].target.offsetTop <= scrollPos) {
                    current = items[i];
                } else {
                    break;
                }
            }
            items.forEach(function (it) {
                it.link.classList.toggle('is-active', it === current);
            });
        }

        window.addEventListener('scroll', updateActive, { passive: true });
        updateActive();
    }

    function boot() {
        initCodeBlocks();
        initTocScrollspy();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
