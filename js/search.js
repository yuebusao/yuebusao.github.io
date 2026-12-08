(function () {
    'use strict';

    var cachedDatas = null;
    var isFetching = false;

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

    function loadSearchIndex(path, cb) {
        if (cachedDatas) {
            cb(cachedDatas);
            return;
        }
        if (isFetching) return;
        isFetching = true;

        $.ajax({
            url: path,
            dataType: 'xml',
            success: function (xmlResponse) {
                cachedDatas = $('entry', xmlResponse).map(function () {
                    return {
                        title: $('title', this).text().trim() || 'Untitled',
                        content: $('content', this).text().replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(),
                        url: $('url', this).text().trim()
                    };
                }).get();
                isFetching = false;
                cb(cachedDatas);
            },
            error: function () {
                isFetching = false;
            }
        });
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
                    var start = Math.max(0, firstPos - 28);
                    var end = Math.min(data.content.length, start + 110);
                    snippet = (start > 0 ? '...' : '') + data.content.slice(start, end) + (end < data.content.length ? '...' : '');
                } else {
                    snippet = data.content.slice(0, 100) + (data.content.length > 100 ? '...' : '');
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
                        '<a href="' + escapeHtml(data.url) + '" class="search-result-title">' + safeTitle + '</a>' +
                        (safeSnippet ? '<p class="search-result-snippet">' + safeSnippet + '</p>' : '') +
                    '</li>'
                );
            }
        });

        if (items.length === 0) {
            resultEl.innerHTML = '<div class="search-result-panel"><p class="local-search-empty">没有找到匹配的文章，换个关键词试试吧。</p></div>';
            return;
        }

        resultEl.innerHTML =
            '<div class="search-result-panel">' +
                '<div class="search-result-header">找到 ' + items.length + ' 篇相关文章</div>' +
                '<ul class="search-result-list">' + items.join('') + '</ul>' +
            '</div>';
    }

    function initSearch() {
        var input = document.getElementById('local-search-input');
        var resultEl = document.getElementById('local-search-result');
        var clearBtn = document.getElementById('local-search-clear');
        if (!input || !resultEl) return;

        function clearSearch() {
            input.value = '';
            resultEl.innerHTML = '';
            if (clearBtn) clearBtn.hidden = true;
        }

        input.addEventListener('focus', function () {
            loadSearchIndex('/search.xml', function (datas) {
                if (input.value.trim()) {
                    renderResults(input.value, datas, resultEl);
                }
            });
        });

        input.addEventListener('input', function () {
            var val = input.value;
            if (clearBtn) clearBtn.hidden = !val.length;
            if (!val.trim()) {
                resultEl.innerHTML = '';
                return;
            }
            loadSearchIndex('/search.xml', function (datas) {
                renderResults(val, datas, resultEl);
            });
        });

        input.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                clearSearch();
                input.blur();
            } else if (e.key === 'Enter') {
                e.preventDefault();
            }
        });

        if (clearBtn) {
            clearBtn.addEventListener('click', function () {
                clearSearch();
                input.focus();
            });
        }

        document.addEventListener('click', function (e) {
            var wrap = document.querySelector('.site-search-wrap');
            if (wrap && !wrap.contains(e.target)) {
                resultEl.innerHTML = '';
            }
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initSearch);
    } else {
        initSearch();
    }
})();
