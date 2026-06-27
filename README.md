# Over Firewall Reachable Test Script

Windows PowerShell だけで、TCP アプリケーション通信の到達性を確認するための検証スクリプトです。

TCP 接続時の TTL (Time To Live) を 1 から順に増やし、途中経路で返る ICMP (TTL Exceeded) の応答を観測しながら、最終的に対象アプリケーションポートへ到達できるかを確認します。

## 目的

- Firewall 越しのアプリケーション到達性を確認する
- どのホップで TTL Exceeded が返るかを観測する
- 最終的に対象 TCP ポートに接続可能かを判定する

## 特徴

- Windows PowerShell のみで実行可能
- 追加インストール不要
- TCP の TTL を段階的に増加させて確認
- ICMP 応答を併せて観測して経路状況を把握
- オプションで Python + Scapy 版を利用可能 (ICMP 応答照合を強化)

## 動作環境

- OS: Windows
- 実行シェル: Windows PowerShell
- 追加ソフトウェア: 不要

## 重要な前提

- Raw Socket を使用するため、管理者権限で PowerShell を起動して実行してください。
- ネットワーク機器や Firewall 設定により、ICMP が抑止される場合があります。
- ICMP が抑止されていても、TCP 接続自体は到達可能なケースがあります。

## ファイル構成

- [powershell/tcp_trace_for_firewall_check4.ps1](powershell/tcp_trace_for_firewall_check4.ps1)
- [python/tcp_ttl_reachability_probe.py](python/tcp_ttl_reachability_probe.py)
- [python/requirements-python.txt](python/requirements-python.txt)
- [python/probe_config.json](python/probe_config.json)
- [python/probe_config_multi.json](python/probe_config_multi.json)

## 使い方

1. PowerShell を管理者として起動する
2. スクリプトのあるフォルダに移動する
3. スクリプトを実行する

実行例:

```powershell
cd C:\Users\0018550835\Desktop\案件\portforio\firewall
.\powershell\tcp_trace_for_firewall_check4.ps1
```

## 設定変更ポイント

スクリプト内の以下を必要に応じて変更してください。

- targets: 確認対象の接続先 (名前、IP、ポート)
- maxTTL: 最大 TTL
- timeoutMs: 接続待ち時間 (ミリ秒)

例:

```powershell
$targets = @(
  @{ name = "Target A"; IP = "203.0.113.10"; Port = 443 },
  @{ name = "Target B"; IP = "198.51.100.20"; Port = 22 }
)

$maxTTL = 20
$timeoutMs = 3000
```

## 出力の見方

主な出力パターン:

- TTL n -> TTL Exceeded at hop: x.x.x.x
  - n ホップ目で TTL 超過。途中経路の応答あり。

- TTL n -> Success (Reached Target)
  - 対象 TCP ポートへの接続に成功。到達性あり。

- TTL n -> No ICMP reply (possibly filtered)
  - ICMP 応答なし。経路上でフィルタされている可能性あり。

## 判定の考え方

- 最終的に Success が表示されれば、対象アプリケーション通信は到達可能です。
- No ICMP reply が途中で出ても、最終的に Success なら到達可能と判断できます。
- Success が出ない場合は、Firewall、ルーティング、ポート閉塞、宛先サービス状態を確認してください。

## 注意事項

- 本スクリプトは検証用途です。
- 本番環境で使用する際は、事前に運用ルールに従ってください。
- 通信先の利用許可を得たうえで実行してください。

## Python 版 (安定性強化オプション)

PowerShell 版で、ルーターが ICMP Reply に追加情報を付与するなどの理由で
判定が不安定になる場合に、Python 版を利用できます。

Python 版は、ICMP に含まれる「元の IP/TCP ヘッダ (引用部)」を解析し、
以下が一致する返信だけを採用します。

- 宛先 IP
- 宛先ポート
- 送信元エフェメラルポート

これにより、無関係な ICMP を誤って拾う可能性を下げています。

### 追加要件

- Python 3.10+
- scapy
- 管理者権限での実行を推奨

インストール例:

```powershell
py -m pip install -r .\python\requirements-python.txt
```

※ `pip` コマンドが見つからない環境では、上記のように `py -m pip` を使用してください。

### 実行例

```powershell
py .\python\tcp_ttl_reachability_probe.py --name "Target A" --ip 57.180.197.160 --port 22 --max-ttl 20 --timeout 3 --retries 2
```

### 設定ファイルで通信先を指定する

`python/probe_config.json` に通信先とパラメータを記載して実行できます。

実行例:

```powershell
py .\python\tcp_ttl_reachability_probe.py --config .\python\probe_config.json
```

CLI で指定した項目は設定ファイルより優先されます。

例 (ポートだけ上書き):

```powershell
py .\python\tcp_ttl_reachability_probe.py --config .\python\probe_config.json --port 443
```

### 複数ターゲットを順次実行する

`targets` 配列を持つ設定ファイルを指定すると、上から順に実行します。

実行例:

```powershell
py .\python\tcp_ttl_reachability_probe.py --config .\python\probe_config_multi.json
```

設定ルール:

- `defaults` は共通デフォルト値
- `targets` の各要素で `name`, `ip`, `port` を指定
- `targets` 側に `timeout`, `retries` などを個別指定すると、そのターゲットだけ上書き
- CLI で指定した値は、全ターゲットに対して最優先で上書き

主なオプション:

- --name: 表示名
- --ip: 宛先 IPv4
- --port: 宛先 TCP ポート
- --config: JSON 設定ファイルパス
- --max-ttl: 最大 TTL
- --timeout: 各プローブの待機秒数
- --retries: TTL ごとの再試行回数

## 今回確認された制約 (重要)

- `tracert` でホップ応答が見える場合でも、TCP SYN ベースの TTL プローブでは一部ホップ (例: TTL 8-10) が `No reply` になることがあります。
- これは実装不具合ではなく、経路上のルーター/Firewall による ICMP 応答制限、レート制限、またはプロトコル別の応答ポリシー差によって発生します。
- 実運用では `--retries` と `--timeout` を増やし、複数回測定した結果で判断してください。
