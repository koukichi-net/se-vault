# SSH ホスト、sshm、AI エージェント

[English](ssh.md) | 日本語

se-env は、SSH ホストのパスワード・秘密鍵・接続情報をプロファイルに保存し、ディスクにもコマンドライン引数にも環境変数にも書かずに、システムの `ssh` へ渡せます。その上で次の3つを用意しています。

- `se-env ssh`：登録したホスト用の `ssh` の代わり
- `se-env sshm`：[sshm](https://github.com/Gu1llaum-3/sshm)（SSH 接続を管理する TUI）を、sshm が起動する ssh がすべて se-env を通るようにして起動する
- `se-env ssh-mcp`：AI エージェントが登録ホストでコマンドを実行するための MCP サーバー

se-env 全体に共通することは [design.ja.md](design.ja.md) にあります。この文書では SSH に固有のことを説明します。

## 1. すぐに使う

```sh
# 多くのホストで共通のパスワードと、秘密ではないユーザー名
se-env set noc ROUTER_PASS                      # 伏せ字で入力
se-env set --public noc NOC_USER netops

# ホストを登録する。@KEY は同じプロファイルのほかのキーを指す
se-env host add noc core-rt01 --host 10.0.0.1 --user @NOC_USER --pass-key ROUTER_PASS --tags noc,router
se-env host add noc bastion   --host 192.0.2.10 --user jump --ask-pass          # このホスト専用のパスワード（伏せ字）
se-env host add noc db01      --host 10.0.1.5 --user admin --key-file ~/.ssh/id_db --jump bastion

se-env host setup          # 初回のみ: 補助プログラム、ssh 設定、~/.ssh/config への Include 行（確認あり）
se-env host ls             # Touch ID 不要

se-env ssh core-rt01                 # Touch ID のあとログイン
se-env ssh db01 uptime               # bastion 経由。ホストごとに自分の秘密情報を使う
se-env sshm                          # すべての ssh を se-env 経由にして sshm を起動
```

Windows では Touch ID の代わりに Windows Hello で確認します。それ以外は同じです（§8）。

## 2. ホストの定義

ホストはプロファイルの**公開値のキー1つ** `SSHHOST_<ID>` で表します。値は、空白で区切った `名前=値` の並びです。

```
SSHHOST_CORE_RT01 = alias=core-rt01 host=10.0.0.1 user=@NOC_USER pass=@ROUTER_PASS tags=noc,router
```

| 項目 | 必須 | 値 |
|---|---|---|
| `alias` | ○ | 入力する名前（`ssh core-rt01`）。英数字と `. _ -`。全プロファイルを通して一意 |
| `host` | ○ | アドレスかホスト名、または `@KEY` |
| `user` | | ユーザー名、または `@KEY` |
| `port` | | 1〜65535、または `@KEY` |
| `jump` | | ProxyJump：`[user@]host[:port]`、複数段はカンマ区切り（ふつうはほかの別名）、または `@KEY` |
| `pass` | | パスワードを持つ**秘密の**キーの `@KEY` |
| `key` | | 秘密鍵（OpenSSH 形式か PEM 形式、暗号化なし）を持つ**秘密の**キーの `@KEY` |
| `tags` | | カンマ区切り。sshm と `host ls` に表示される |

- `@KEY` は**同じ**プロファイルのほかのキー（公開値でも秘密でもよい）を指します。名前が不揃いな既存のキー（`WEB_ADDRESS`、`web_user_name`、複数のホストで使う `ROUTER_PASS` など）をそのまま使えます。共通のパスワードを1回変えれば、それを参照するすべてのホストに反映されます。
- `<ID>` は別名から作ります（大文字にし、ほかの文字は `_`、重複するときは番号を付ける）。キー名を一意にするためだけのもので、ホストは必ず `alias` で探します。
- `SSH_` で始まるキー名は使いません。`se-env exec` が誤って `SSH_AUTH_SOCK` や `SSH_ASKPASS` を設定しないためです。
- `SSHPASS_` と `SSHKEY_` は、`host add` が保存するパスワードと鍵のために予約しています。`se-env exec` は、名前がこれで始まるキーを決して渡しません。そのためこれらは、askpass のブローカーとエージェントを通してだけ ssh に届きます（§4）。`get`・`ls`・`list`・`set`・`rm`・セッションでは、ほかのキーと同じに扱います。公開値の定義 `SSHHOST_*` は、これまでどおり `exec` が渡します。ホストが参照しているだけのキー（`--pass-key ROUTER_PASS`）はふつうのキーで、`exec` はほかのキーと同じく渡します。
- 値は厳しく検査します。`@KEY` を解決した後の値も同じです。空白・引用符・`%`・`#`・先頭の `-` は使えません。値は ssh のコマンドラインと ssh の設定ファイルに入るからです。

### コマンド

| コマンド | Touch ID | 内容 |
|---|---|---|
| `host add <profile> <別名> --host <値> [...]` | 既存のプロファイルなら必要（`set` と同じ） | 定義を追加する。同じプロファイルに同じ別名があれば置き換える。`--ask-pass` は `set` と同じ方法（伏せ字のプロンプト、標準入力、ダイアログ。引数では受け取らない）でパスワードを受け取り `SSHPASS_<ID>` に保存。`--key-file <パス>` は秘密鍵を `SSHKEY_<ID>` に保存。パスフレーズ付きなら1回だけ聞き、パスフレーズを外して保存する（se-env の暗号化が代わりになる）。`--pass-key`／`--key-key` は既存のキーを参照する。参照先のキーは存在していなければならない |
| `host ls [<profile>] [--json]` | 不要 | `list` と同じく平文の写しからホストを一覧する。秘密のキーを参照する項目は `（秘密）` と表示し、値は出さない |
| `host rm <profile> <別名>` | 必ず必要（セッションの中でも。`rm` と同じ） | 定義と、`host add` がそのために作った `SSHPASS_<ID>`／`SSHKEY_<ID>` を削除する。ほかのホストが参照していれば残す。それ以外のキーは消さない |
| `host sync` | 不要 | 登録ホストの ssh 設定（`<home>/ssh/config`）を書き直す。`add`・`rm`・`setup`・`sshm` でも自動で行う |
| `host setup [--include \| --no-include]` | 不要 | 初回のみ：補助プログラム（§4）を作り、ssh 設定を書き、`~/.ssh/config` の先頭に `Include <home>/ssh/config` を追加するか尋ねる（元のファイルは `config.se-env.bak` に残す）。MCP の登録コマンドを表示する。2回目以降は何も変えない |

### 生成する ssh の設定

`<home>/ssh/config` は ssh と sshm に別名を教えるためのものです。ホストごとに `# Tags: se-env, <profile>, <タグ>`、`Host <別名>`、そして値が公開されている場合に限り `HostName`・`User`・`Port`・`ProxyJump` を書きます。平文の写しから作る目安にすぎず、`se-env ssh` は実際の値を暗号化された正本から取ります（§3）。ssh の要件どおりモード 0600 です。

## 3. `se-env ssh`

`se-env ssh [ssh のオプション] <接続先> [コマンド]` は、ssh と同じ規則でコマンドラインを読みます。接続先が登録した別名のとき、se-env は次のように動きます。

1. 平文の写しからプロファイルを探し、復号する（Touch ID かセッション）。写しが書き換えられていれば、ほかのコマンドと同じく ssh を起動する前に終了コード 3 で止まる（[design.ja.md](design.ja.md) §3）
2. 定義と、定義が参照するすべての値を**復号したプロファイルから**取る
3. ブローカー（askpass 用）を起動し、鍵があればエージェントも起動する（§4）
4. システムの ssh を子プロセスとして起動する

```
ssh -o HostName=<host> [-o User=<user>] -o Port=<port。なければ 22> [-o ProxyJump=<jump>]
    [-o NumberOfPasswordPrompts=1] [-o IdentityAgent=$SE_ENV_SSH_AGENT -o IdentitiesOnly=no]
    <あなたのオプション> -- <別名> [コマンド]
```

ssh はオプションごとに最初に得た値を使うので、`~/.ssh/config` も生成した設定も、秘密情報の送り先のアドレスとポートを変えられません。ポートは必ず渡します（定義になければ 22）。定義にないユーザーや踏み台は ssh の設定から取られることがあります。踏み台は暗号化された接続を運ぶだけで、確認済みの同じホストの別のユーザーは、パスワードの別の受け取り手ではないからです。`--` の後ろは、ssh はオプションとして読みません。ホスト鍵の確認は ssh の設定どおりで、se-env が `StrictHostKeyChecking` や `UserKnownHostsFile` を足すことはありません。

5. TERM/HUP は ssh へ転送し、Ctrl-C は ssh に任せ、ssh の終了コードで終わる

次のときは、システムの ssh を**そのまま**実行します（Touch ID なし、秘密情報なし）。

- 接続先が登録した別名ではない
- `-p`、`-J`、`-o HostName/Port/ProxyJump/ProxyCommand`、`ssh://…:port`、またはホストの公開されたユーザーと異なるユーザー（`user@`、`-l`、`-o User`）が指定された。接続先を変える指定とホストの秘密情報は混ぜない（標準エラーにそう表示する）
- `-o BatchMode=yes` が指定された（sshm の疎通確認）。これでプロンプトを出してはならない
- `-G`、`-V`、`-Q`、`-O` が指定された

システムの ssh は PATH の絶対パスのディレクトリから探し、シムのディレクトリと se-env 自身は飛ばします。パスワードを渡すには OpenSSH 8.4 以降が必要です（`SSH_ASKPASS_REQUIRE`）。

## 4. 秘密情報が ssh に届くまで

```mermaid
sequenceDiagram
    actor U as あなた
    participant W as se-env ssh
    participant S as ssh（システム）
    participant A as se-env-askpass
    participant R as 接続先
    U->>W: se-env ssh core-rt01
    W->>W: プロファイルを復号（Touch ID かセッション）
    W->>W: run/<id>.ask（ブローカー）と、鍵があればエージェントで待ち受け
    W->>S: ssh -o HostName=... -- core-rt01 を起動<br/>SSH_ASKPASS=<home>/bin/se-env-askpass, SSH_ASKPASS_REQUIRE=force
    S->>R: 接続し、ホスト鍵を確認
    R-->>S: パスワードを要求
    S->>A: プロンプト「user@host's password: 」を付けて起動
    A->>W: run/<id>.ask に接続
    Note over A,W: 互いに確認する<br/>ブローカー: 同じユーザーか、親が自分の起動した ssh そのものか<br/>askpass: 同じユーザーか、ブローカーが自分の祖先か
    W-->>A: パスワード（1回だけ。ふつうのパスワードのプロンプトに限る）
    A-->>S: 標準出力にパスワード
    S->>R: パスワード
    Note over W: 渡した時点か2分後に、パスワードを消去する
```

### パスワード：askpass 補助プログラムとブローカー

`SSH_ASKPASS` にはプログラムのパスしか書けないので、補助プログラムは別名の se-env 自身です：`<home>/bin/se-env-askpass`（macOS ではシンボリックリンク、Windows ではハードリンクかコピー）。この ssh を起動した `se-env ssh` プロセスのブローカーに問い合わせるだけで、プロンプトの文字列から秘密情報を選ぶことはありません。ブローカーがパスワードを渡すのは、次のすべてを満たすときだけです。

- 問い合わせたプロセスが同じユーザーで、その**親が、この se-env が起動した ssh そのもの**である（ProxyJump の中継の ssh や、ほかの何かが起動したプロセスではない）
- 秘密を尋ねるプロンプト（`SSH_ASKPASS_PROMPT` が未設定）で、ふつうのパスワードのプロンプト（`user@host's password:`、`Password:`）に見える。パスフレーズ、新しいパスワード、PIN、ワンタイムコードや確認コードには渡さない
- この実行でまだ渡していない

ssh には `NumberOfPasswordPrompts=1` を渡します。それ以外（ホスト鍵の確認、あなた自身の鍵のパスフレーズ、ワンタイムコード、2回目の入力など）は、ssh と同じように補助プログラムが端末（`/dev/tty`。Windows ではコンソール）であなたに尋ねます。端末がないとき（バッチモード、§6）は何も出力せずに失敗します。

### 鍵：1つの ssh のためのエージェント

`key=` のあるホストでは、その鍵だけを持つ ssh-agent プロトコルのエンドポイントを用意します。macOS では `run/` の AF_UNIX ソケット、Windows では名前付きパイプです。ssh には `-o IdentityAgent=$SE_ENV_SSH_AGENT -o IdentitiesOnly=no` を渡します（変数の中身はパスで、秘密ではありません）。エージェントは se-env が起動した ssh プロセスにだけ応え、一覧と署名だけを行い、鍵の追加・削除・ロックは断ります。最初の署名（ログイン）か2分後に、鍵を忘れます。

秘密情報はディスクにも、コマンドラインにも、環境変数にも置きません。se-env が ssh に設定する環境変数は次のとおりで、どれも秘密ではありません。

| 変数 | 設定するとき | 値 |
|---|---|---|
| `SSH_ASKPASS`、`SSH_ASKPASS_REQUIRE` | パスワードのあるホスト | 補助プログラムのパス、`force` |
| `SE_ENV_SSH_BROKER` | パスワードのあるホスト | ブローカーのソケットのパス |
| `SE_ENV_SSH_AGENT` | 鍵のあるホスト | エージェントのソケットかパイプのパス |
| `SE_ENV_SSH_BATCH` | バッチモード（MCP） | `1`。シムを通る ProxyJump の中継もバッチモードにする |
| `SE_ENV_SSH_NONCE` | MCP サーバーが子プロセスに設定 | 乱数。子は ssh を起動したことを、これを付けて標準エラーで知らせる |
| `PATH` | 常に | あなたの PATH の先頭に `<home>/shim` を置いたもの（あれば）。ProxyJump の中継がシムを見つけるため |

呼び出し元が持っていたこれらの変数の値は、ssh にも sshm にも渡しません。se-env の値を渡すか、何も渡しません（§3 で ssh をそのまま実行するときは、呼び出し元の環境変数のままです）。

### 踏み台

`jump=bastion` のとき、ssh はもう1つの ssh（`ssh -W host:port bastion`）を起動します。OpenSSH は、自分の `argv[0]` にスラッシュがなければ、そのプログラムを `PATH` から探します。そこで se-env は ssh を `ssh` という名前で、PATH の先頭に `<home>/shim` を置いて起動します。`bastion` も登録ホストなら、中継も `se-env ssh` を通り、自分の秘密情報を使います（セッションの外では Touch ID も別に1回）。中継の askpass には、外側のブローカーは決して応えません。その親は中継の ssh だからです。

## 5. sshm

`se-env sshm [引数]` は ssh の設定を作り直してから、PATH の先頭に `<home>/shim` を置いて sshm（PATH から探す）を起動します。`shim/ssh` も se-env です（シンボリックリンク。Windows では `<home>\bin\se-env.exe ssh` を起動するだけの小さなコピー）。そのため、sshm が起動する ssh はすべて `se-env ssh` になります。

- TUI や `sshm <host> <command>` から登録ホストへ接続すると、Touch ID（またはセッション）のあとログインする
- 踏み台のあるホストについて、sshm の疎通確認は `ssh -o BatchMode=yes ...` を実行する。se-env はこれをそのまま本物の ssh に渡すので、Touch ID は出ない。OpenSSH は BatchMode を ProxyJump の中継に引き継がないので、パスワードのある踏み台の先のホストを確認すると、ssh 自身のパスワードのプロンプトが sshm の端末に出ることがある。se-env がそのために復号することはない。ほかのホストは sshm 自身が TCP で確認する
- 登録していないホストは、これまでどおり使える

sshm は `~/.ssh/config`（`-c`／`--config` を指定したときはそのファイル）にあるホストを一覧するので、`host setup` で Include 行の追加を勧めています。そのファイルが生成した設定を読み込んでいなければ、`se-env sshm` はそう表示してから起動します。

登録ホストを sshm（またはその設定ファイル）で編集しても、`se-env ssh` の接続先は変わりません。HostName と、定義にあれば User・Port・ProxyJump は、暗号化された定義から取ります（§3。定義にポートがなければ 22）。ユーザーとパスワードは組で保存しているので、別のユーザーで入るには別の定義が要ります。登録ホストを変えるときは、`se-env host add <profile> <別名> ...` で定義を置き換えてください。`se-env sshm` は起動時に、sshm の設定ファイルにあるこれらの設定のうち定義と異なるものを表示します（そのファイルだけを見て、そこから読み込むファイルは見ません。秘密のキーに置いた値は比べません）。sshm 自身が秘密情報を見ることはありません。sshm はそのプロジェクトのページに従ってインストールしてください（例：`brew install Gu1llaum-3/sshm/sshm`）。

## 6. AI エージェント用の MCP サーバー

`se-env ssh-mcp [--only p1,p2]` は stdio の MCP サーバー（改行区切りの JSON-RPC 2.0）です。2026-07-28 のステートレスなプロトコル（`server/discover`、リクエストごとの `_meta`）と、それ以前のハンドシェイク方式（`initialize`。2025-11-25 と 2025-06-18。それより古い版を求めるクライアントには 2025-11-25 を返す）の両方に応えます。

| ツール | 承認 | 内容 |
|---|---|---|
| `ssh_list_hosts {query?, profile?, tag?}` | 不要 | 平文の写しからのホスト一覧（`host ls --json` と同じ） |
| `ssh_host_info {host}` | 不要 | 1台の情報。`sshm info` に倣った形（`se-env.ssh.info.v1`） |
| `ssh_ping {host, timeout_seconds?}` | 不要 | TCP 接続と SSH のバナーを確認。秘密情報は使わない。踏み台経由のホストや、アドレスが秘密のホストは確認しない |
| `ssh_exec {host, command, timeout_seconds?, stdin?}` | セッションの外では1回ごとに Touch ID | コマンドを実行し、終了コード、標準出力、標準エラー（それぞれ 100 kB で打ち切り、打ち切りの有無も返す）、時間切れかどうか、所要時間を返す |

安全のための仕組み：

- **サーバーは秘密情報を持たない。** `ssh_exec` のたびに新しい `se-env __ssh-batch <profile> <別名> <コマンド>` を起動し、その呼び出しのためだけに復号する。セッションの外では、呼び出しごとにコマンドの文字列を含む Touch ID のダイアログ（「AI エージェントのために ssh で「…」を実行」）が出る。`se-env session` の中ではセッションが応え、確認はない。
- **ダイアログに出るコマンドの文字列。** 空白・制御文字・書式文字、空白に見えることが分かっている文字（ハングルや点字の埋め草など）、それらに付いた結合文字の連続は、1つの空白にする。同じ文字が4つ以上続く部分（結合文字が付いた文字は、まとめて1文字と数える）は、その文字1つと `×N` で表す（例：`=×5`。文字どおりの `x×5` と見分けはつかない）。そのうえで最大300文字を表示し、表示しなかった文字数を示す。限界：見える文字の埋め草（2種類以上の文字の繰り返しや、3文字ごとに途切れる連続）は、300文字の大半を占めることができる。ダイアログのフォントでは空白に見えるが se-env が知らない文字も同じである。ダイアログの文字列は最後まで読み、大部分が埋め草のコマンドは疑うこと。
- **モデルが選べるのは別名とコマンドだけ。** 別名は登録済み（かつ `--only` の範囲内）でなければならず、ssh のオプションは一切受け付けない。
- **バッチモード：** 端末なし（`-T`。子プロセスは制御端末のない新しいセッションで動く）、`ForwardAgent=no`、`ForwardX11=no`、`ClearAllForwardings=yes`、`ConnectTimeout=15`。1回のパスワード以外のプロンプトはすべて失敗する。パスワードのホストでは askpass 補助プログラムが断り（OpenSSH 8.4 以降が必要）、鍵のホストでは ssh 自身の `BatchMode=yes` が断る（そのため Windows 10 の 8.1 のような古いクライアントでも鍵のホストは使える）。ホスト鍵が未知か変わっていれば呼び出しは失敗する。一度 `se-env ssh <別名>` で自分で接続し、鍵を確認すること。
- 時間切れや `notifications/cancelled` では、プロセスツリー全体を終了させる（macOS ではプロセスグループ、Windows ではジョブオブジェクト）。呼び出しがふつうに終わったときも、その呼び出しが手元に残したプロセス（`ProxyCommand` が起動したものなど）を終了させる。
- 平文の写しが書き換えられていれば、何も実行せず、`se-env ls --verify <profile>` を実行するよう伝えるエラーを返す。
- 秘密情報を返すツールはない。

Claude Code への登録：

```sh
claude mcp add se-env-ssh -- ~/.local/bin/se-env ssh-mcp
claude mcp add se-env-ssh -- ~/.local/bin/se-env ssh-mcp --only noc     # 一部のプロファイルだけ
```

JSON で書く場合：

```json
"se-env-ssh": {
  "command": "/Users/<you>/.local/bin/se-env",
  "args": ["ssh-mcp", "--only", "noc"]
}
```

Windows では `command` に se-env.exe のフルパスを書きます。サーバーを `se-env exec` で起動しないでください。サーバーは秘密情報を必要とせず、`exec` を使うとプロファイル全体がサーバーの環境変数に入ります。

## 7. 脅威モデル：SSH で加わること

[design.ja.md](design.ja.md) §7 に加えて：

### 守れるもの

- 保存中と、ssh へ渡す途中の秘密情報：ファイルにも引数にも環境変数にも置かない。パスワードは `run/` のソケットで1つのプロセスに1回だけ渡し、鍵は se-env のプロセスから出ない。
- 秘密情報の送り先：アドレスとポートは暗号化された正本から取る（定義にポートがなければ 22）。ユーザーと踏み台も、定義にあれば正本から取る。平文の写し、生成した設定、`~/.ssh/config` の `HostName` や `Port` では、これらを変えられない。se-env の値が ssh のコマンドラインの先頭にあり、写しが書き換えられていれば se-env は終了コード 3 で止まる。定義にないユーザーや踏み台は ssh の設定から取られる（§3）。ssh のほかの設定は接続に影響しうる（次の項を参照）。
- ほかのプロセス（macOS）：ブローカーとエージェントは、カーネルが示す、se-env が起動した ssh（askpass の場合はその子）にだけ応える。あなたのほかのプログラムがソケットを見つけても、何も得られない。Windows ではこれが弱い。あなたの権限で動くプログラムは、開けるプロセスを親に指定してプロセスを起動できる（`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`）ので、[windows.ja.md](windows.ja.md) 13章がセッションについて書いているのと同じく、その ssh の子になりすませる。
- AI：MCP サーバーを通して実行できるのは、あなたが登録したホストでのコマンドだけで、セッションの外ではコマンドごとにあなたの承認が要る。

### 守れないもの・限界

- **ssh 自身の設定が ssh の直接の子として実行するコマンドは、パスワードを手に入れられる**（askpass 補助プログラムを起動する `ProxyCommand` で確かめた）。`ProxyCommand`、`KnownHostsCommand`、`LocalCommand`、`Match exec` がこれに当たり、ブローカーはそれらを ssh 自身の askpass と区別できない。
- **ssh 自身の設定は ssh が信頼する。** `~/.ssh/config` と、そこから読み込むすべてのファイル（生成した `<home>/ssh/config` も）は se-env の保護の外にある。そこに書かれたコマンド（`ProxyCommand`、`LocalCommand`、`KnownHostsCommand`、`Match exec` など）は ssh の子として動くので、askpass 補助プログラムを自分で起動し、ssh より先にパスワードを受け取れてしまう。`jump` のないホストでは `ProxyCommand` が経路も決める。ホスト鍵の確認を無効にする設定があれば、なりすましたサーバーがパスワードを受け取れる。ssh の設定ファイルは se-env のホームと同じように守ること。
- **`se-env exec <profile>`** は `SSHPASS_<ID>` と `SSHKEY_<ID>` を渡さない（§2）が、それ以外のキーはすべて環境変数として渡す。ホストが参照しているだけのパスワード（`--pass-key`）も渡す。共通のパスワードを環境変数に置きたくないときは、`exec` で使わないプロファイルに置くか、`--ask-pass` で保存すること。
- **エージェント転送：** ssh の設定でそのホストに `ForwardAgent` が有効なら、接続している間、相手側は ssh を通して鍵を使える（鍵を忘れるのは、ログインの署名の後か2分後）。se-env が転送を止めるのはバッチモードだけ。
- **接続した後**にあなたが入力することや、相手側の動作は se-env の範囲外。
- **セッションの中**では、AI（とセッション内のほかのすべてのプログラム）が、セッションのプロファイルにある登録ホストすべてで、確認なしにコマンドを実行できる。`session` でも `ssh-mcp` でも `--only` を作業に必要なプロファイルに絞り、有効期限を短くすること。
- **登録したアプリの中**（`se-env app add`）も同じである。SSH ホストのあるプロファイルをアプリに登録すると、有効期限の間は、`ssh-mcp` のコマンドごとの承認がなくなる。コマンドごとに承認したいホストは別のプロファイルに置き、アプリには登録しないこと。ホストの定義の変更（`host add`、`host rm`）は、アプリの中でも本人確認を求める。
- 登録した**踏み台**は自分の本人確認を求める（セッションの外では Touch ID が2回）。ssh は子プロセスの `SSH_AUTH_SOCK` をそのホスト用のエージェントに変えるので、鍵で入るホストの、登録していない踏み台では、いつもの ssh-agent を使えない。
- **`IdentitiesOnly`：** 鍵のホストでは se-env が `-o IdentitiesOnly=no` を渡す。これは ssh の設定にある `IdentitiesOnly yes`（`Host *` の下によくある）より優先されるので、ssh はエージェントの鍵を使う。そのあと ssh は、あなたの既定の鍵ファイル（`~/.ssh/id_*`）も試す。
- メモリ：復号したプロファイルは Go の文字列になる。se-env はパスワードと鍵の自分の写しを消すが、プロセスが終わる前にすべての写しが消えるとは保証できない。
- `host ls`、生成した設定、`ssh_ping` は平文の写しを使う。次に復号するまで検証されない。

## 8. Windows

- 補助プログラム：`<home>\bin\se-env-askpass.exe`（se-env.exe のハードリンクかコピー）と `<home>\shim\ssh.exe`（`<home>\bin\se-env.exe ssh` を起動するだけのコピー。DLL、ダイアログ、プラグインの親プロセスの確認は、プログラムのあるディレクトリで決まるため）。`host setup` と `se-env sshm` が作り、se-env を更新した後は置き換える。
- システムの `ssh.exe` は Win32-OpenSSH（`C:\Windows\System32\OpenSSH`）。パスワードには 8.4 以降が必要。
- 鍵のエージェントは名前付きパイプ `\\.\pipe\se-env-agent-<乱数>` で、インスタンスは常に1つ。毎回 `FILE_FLAG_FIRST_PIPE_INSTANCE` で作り（se-env が作り、その名前を先に取った者はいない）、あなたのユーザーには読み書きだけを許し（横にインスタンスを作る権利は与えない）、リモートのクライアントは断り、クライアントのプロセス ID が se-env の起動した ssh であることを確かめる。`se_env_win.dll` ではなく `golang.org/x/sys/windows`（kernel32）を直接使う。
- askpass 補助プログラムの質問はコンソール（`CONIN$`／`CONOUT$`）に出る。
- バッチモードでは、ssh はコンソールウィンドウなしで、se-env が終わると一緒に終わるジョブオブジェクトの中で動く。MCP サーバーの子プロセスとその ssh は一時停止の状態で作り、ジョブに入れてから動かすので、そこから起動されたものがジョブの外に出ることはない。
- これらの Windows の部分はコンパイルの確認だけで、実機ではまだ試していない。実機で確かめること：
  - 名前付きパイプのパスでの `IdentityAgent=$SE_ENV_SSH_AGENT` と、読み書きだけを許す DACL のパイプを Win32-OpenSSH が開けるか
  - ProxyJump の中継がシムに届くか（Win32-OpenSSH は `ssh.exe` を自分のディレクトリから起動するかもしれず、CreateProcess はそこを最初に探す）
  - 補助プログラムのパスに空白があるときの `SSH_ASKPASS`
  - askpass 補助プログラムのコンソール（`CONIN$`／`CONOUT$`）での質問と、Ctrl-C
  - 接続が終わった後、クライアントがまだ自分の側を持っている間にパイプを作り直せるか（se-env は約2秒間やり直す）
  - インスタンスとインスタンスの間の一瞬に、あなたの権限で動くプログラムがパイプの名前を作れてしまう。その場合 ssh は署名の要求をそちらに送る（鍵が渡ることはない）
  - 最初の接続が開いている間の2つ目のエージェント接続は `ERROR_PIPE_BUSY` になる（インスタンスは常に1つ）
  - MCP サーバーがコンソールウィンドウなし（`CREATE_NO_WINDOW`）で起動した se-env から出る Windows Hello のダイアログ
  - MCP サーバー自身がすでにジョブの中で動いているとき（セッションや、クライアントのジョブ）の、入れ子のジョブオブジェクト

## 9. ファイル

```
<home>/
  bin/se-env-askpass     askpass 補助プログラム（シンボリックリンク。Windows: se-env-askpass.exe）
  shim/ssh               sshm 用の ssh（シンボリックリンク。Windows: bin\se-env.exe を起動する ssh.exe）
  ssh/config             登録ホストの ssh 設定（生成物。目安のみ）
  run/<id>.ask           se-env ssh の実行中だけあるブローカーのソケット
  run/<id>.agt           se-env ssh の実行中だけあるエージェントのソケット（macOS）
```
