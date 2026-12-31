# Release

These steps are for the repository owner. Pushing a `v*` tag starts `.github/workflows/release.yml`, which publishes `ultraprobe` to npm with Trusted Publishing and then creates the GitHub Release. Agents and pull requests must not publish.

The package is public. The npm maintainer account is `ppcvote`. The GitHub repository is `ppcvote/ultraprobe`.

## One-time setup on npmjs.com

Do this once, signed in as `ppcvote`, before the first trusted publish:

1. Open [https://www.npmjs.com/package/ultraprobe](https://www.npmjs.com/package/ultraprobe).
2. Open **Settings**.
3. Find **Trusted Publisher** (Trusted publishing).
4. Choose **GitHub Actions**.
5. Enter exactly:
   - **Organization or user:** `ppcvote`
   - **Repository:** `ultraprobe`
   - **Workflow filename:** `release.yml`
   - **Environment name:** leave blank
6. Under allowed actions, enable **Allow `npm publish`**. Configurations created after 3 September 2026 otherwise allow only `npm stage publish`, and this workflow runs `npm publish`.
7. Save the trusted publisher.

npm does not verify those fields when you save them. A mismatch fails later at publish time with an authentication error. Fields are case-sensitive. Enter only the workflow filename, not `.github/workflows/release.yml`.

A newly created trusted publisher must complete its first successful publish within 2 days. If it expires, delete it, create it again, and publish within 2 days.

This workflow uses GitHub OIDC. Do not add an `NPM_TOKEN` secret. After the first successful trusted publish, npm recommends **Settings → Publishing access → Require two-factor authentication and disallow tokens**. Trusted publishing keeps working after that change.

Trusted publishing needs npm CLI 11.5.1 or later and Node 22.14.0 or later. The release workflow installs npm 12.2.3 on Node 24. Provenance is generated for this public package from the public repository. The workflow still passes `--provenance --access public`.

## Release steps

1. In a pull request, bump the version in `package.json` and `package-lock.json`, and add a dated `CHANGELOG.md` heading for that version. Merge the pull request after CI is green.
2. Check out the merge commit on `main`.
3. Create an unsigned tag whose name is `v` plus the `package.json` version, then push the tag:

```bash
git checkout main
git pull origin main
git -c tag.gpgSign=false tag vX.Y.Z
git push origin vX.Y.Z
```

Use the real version in place of `X.Y.Z`. `git -c tag.gpgSign=false` skips GPG signing when this machine is configured to sign tags. An unsigned tag is enough.

4. GitHub Actions runs **Release** for that tag. The workflow checks out the tag, fails if the tag does not match `package.json`, runs `npm ci`, build, typecheck, and the full test suite, refuses the publish if that version is already on npm, then runs `npm publish --provenance --access public`. After a successful publish it creates the GitHub Release for the tag with generated notes, unless that release already exists.

Pull requests and branch pushes do not publish. To publish an existing tag by hand, open **Actions → Release → Run workflow** and enter the tag, for example `vX.Y.Z`.

Confirm the publish:

```bash
npm view ultraprobe version
```

## What this workflow will not do

- It will not publish from a pull request or from a branch push.
- It will not publish a tag whose name is not `v` plus `package.json` `version`.
- It will not publish a version that `registry.npmjs.org` already serves.
- It will not use a long-lived npm token or a one-time password from an authenticator app.

## 維護者：一次設定與之後的發佈

在 npmjs.com 以 `ppcvote` 登入，打開套件 `ultraprobe` 的 **Settings → Trusted Publisher → GitHub Actions**，填：

- Organization or user：`ppcvote`
- Repository：`ultraprobe`
- Workflow filename：`release.yml`
- Environment name：空白
- 允許的動作：勾選 **Allow `npm publish`**

存好之後 2 天內要完成第一次成功發佈，否則這組設定會過期。不要新增 `NPM_TOKEN`。

之後每次發佈：先開 PR 改版本並合併，再推 tag。若本機 git 會簽 tag，用：

```bash
git -c tag.gpgSign=false tag vX.Y.Z
git push origin vX.Y.Z
```

不必在自己的電腦輸入驗證器 OTP，也不必在本機跑 `npm publish`。推上 `vX.Y.Z` 之後，GitHub Actions 會發佈到 npm，並建立 GitHub Release。
