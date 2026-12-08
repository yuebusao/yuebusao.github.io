# Squirt1e's Blog (Hexo Source)

从 `https://github.com/yuebusao/yuebusao.github.io` 还原并轻量美化的 Hexo 7 博客源码仓库（域名：`squirt1e.top`）。

- **`source` 分支**：存放 Hexo 源码（Markdown 文章、主题、配置）
- **`master` 分支**：存放 Hexo 构建后的静态网页（GitHub Pages 发布分支）

## 日常更新博客

```bash
# 1. 在 source/_posts/ 下新建或编辑 Markdown
npm run new -- "文章标题"

# 2. 本地预览（可选，需先 npm ci / npm install）
npm run server

# 3. 推送到 source 分支，GitHub Actions 会自动构建并发布到 master
git add .
git commit -m "post: 添加新文章"
git push origin source
```

> 也可以直接在本地执行 `npm run deploy` 手动构建并推送到 `master` 分支。

## 写文章 Front-matter 示例

```markdown
---
title: 我的新文章
date: 2026-12-08 13:00:00
categories: 安全研究
tags:
  - 漏洞挖掘
  - Java安全
---
```

- **草稿**：放在 `source/_drafts/` 下，不会被发布到线上；写完后移到 `source/_posts/` 即可。
- **加密文章**：在 Front-matter 中增加 `password: 你的密码` 即可由 `hexo-blog-encrypt` 自动加密。历史上的两篇加密文章（`trick-zone.md`、`wa-jue-mou-cms-qian-tai-rce-zong-jie.md`）已无损保留原密文块，在网页端输入原密码仍可正常解密。
