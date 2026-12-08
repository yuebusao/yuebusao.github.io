(function () {
    'use strict';

    var cachedDatas = null;
    var fetchPromise = null;

    function escapeHtml(str) {
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function escapeRegex(str) {
        return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }

    function loadSearchIndex() {
        if (cachedDatas) return Promise.resolve(cachedDatas);
        if (fetchPromise) return fetchPromise;

        fetchPromise = fetch('/search.xml')
            .then(function (res) { return res.text(); })
            .then(function (xmlText) {
                var doc = new DOMParser().parseFromString(xmlText, 'application/xml');
                var entries = Array.prototype.slice.call(doc.querySelectorAll('entry'));
                cachedDatas = entries.map(function (entry) {
                    var titleEl = entry.querySelector('title');
                    var contentEl = entry.querySelector('content');
                    var urlEl = entry.querySelector('url');
                    var rawContent = contentEl ? contentEl.textContent : '';
                    return {
                        title: titleEl ? titleEl.textContent.trim() : 'Untitled',
                        content: rawContent.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(),
                        url: urlEl ? urlEl.textContent.trim() : '#'
                    };
                });
                return cachedDatas;
            })
            .catch(function () {
                fetchPromise = null;
                return [];
            });

        return fetchPromise;
    }

    function renderResults(query, datas, resultEl) {
        var trimmed = query.trim();
        if (!trimmed) {
            resultEl.innerHTML = '';
            return;
        }
        var keywords = trimmed.toLowerCase().split(/[\s\-]+/).filter(Boolean);
        var items = [];

        datas.forEach(function (data) {
            var titleLower = data.title.toLowerCase();
            var contentLower = data.content.toLowerCase();
            var firstPos = -1;

            var matched = keywords.every(function (kw) {
                var ti = titleLower.indexOf(kw);
                var ci = contentLower.indexOf(kw);
                if (ti < 0 && ci < 0) return false;
                if (firstPos < 0 && ci >= 0) firstPos = ci;
                return true;
            });

            if (matched) {
                var snippet = '';
                if (firstPos >= 0) {
                    var start = Math.max(0, firstPos - 24);
                    var end = Math.min(data.content.length, start + 96);
                    snippet = (start > 0 ? '…' : '') + data.content.slice(start, end) + (end < data.content.length ? '…' : '');
                } else {
                    snippet = data.content.slice(0, 88) + (data.content.length > 88 ? '…' : '');
                }

                var safeTitle = escapeHtml(data.title);
                var safeSnippet = escapeHtml(snippet);
                keywords.forEach(function (kw) {
                    var re = new RegExp('(' + escapeRegex(escapeHtml(kw)) + ')', 'gi');
                    safeTitle = safeTitle.replace(re, '<mark>$1</mark>');
                    safeSnippet = safeSnippet.replace(re, '<mark>$1</mark>');
                });

                items.push(
                    '<li>' +
                        '<a href="' + escapeHtml(data.url) + '" class="search-result-link">' +
                            '<span class="search-result-title">' + safeTitle + '</span>' +
                            (safeSnippet ? '<span class="search-result-snippet">' + safeSnippet + '</span>' : '') +
                        '</a>' +
                    '</li>'
                );
            }
        });

        if (items.length === 0) {
            resultEl.innerHTML = '<div class="search-result-panel"><p class="local-search-empty">未找到匹配内容</p></div>';
            return;
        }

        resultEl.innerHTML =
            '<div class="search-result-panel">' +
                '<ul class="search-result-list">' + items.join('') + '</ul>' +
            '</div>';
    }

    function initSearch() {
        var toggleBtn = document.getElementById('search-toggle');
        var drawer = document.getElementById('search-drawer');
        var input = document.getElementById('local-search-input');
        var resultEl = document.getElementById('local-search-result');
        var clearBtn = document.getElementById('local-search-clear');
        if (!toggleBtn || !drawer || !input || !resultEl) return;

        function openSearch() {
            drawer.hidden = false;
            toggleBtn.setAttribute('aria-expanded', 'true');
            input.focus();
            loadSearchIndex();
        }

        function closeSearch() {
            input.value = '';
            resultEl.innerHTML = '';
            if (clearBtn) clearBtn.hidden = true;
            drawer.hidden = true;
            toggleBtn.setAttribute('aria-expanded', 'false');
        }

        toggleBtn.addEventListener('click', function () {
            if (drawer.hidden) {
                openSearch();
            } else {
                closeSearch();
            }
        });

        input.addEventListener('input', function () {
            var val = input.value;
            if (clearBtn) clearBtn.hidden = !val.length;
            if (!val.trim()) {
                resultEl.innerHTML = '';
                return;
            }
            loadSearchIndex().then(function (datas) {
                renderResults(val, datas, resultEl);
            });
        });

        input.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                closeSearch();
            } else if (e.key === 'Enter') {
                e.preventDefault();
            }
        });

        if (clearBtn) {
            clearBtn.addEventListener('click', function () {
                input.value = '';
                resultEl.innerHTML = '';
                clearBtn.hidden = true;
                input.focus();
            });
        }

        document.addEventListener('keydown', function (e) {
            if (e.key === '/' && document.activeElement && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) {
                e.preventDefault();
                openSearch();
            }
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initSearch);
    } else {
        initSearch();
    }
})();
