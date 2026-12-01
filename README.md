# fd-line-auth

门 K（per-line）短命令牌的**线侧离线校验**，全系各线共用一份。

此前每个线仓各存一份 `line_token.py`（wire / info / sentiment / text-core /
zhengxin / lex / erp），靠文件头注「逻辑逐条对齐」维持一致；一份的安全面漂移
（TTL 上限、原因码集合、算法集合、校验顺序）不会让任何东西变红。本包把它变成
一个可依赖的版本化实现。

## 用法

显式配置（线自己从 pydantic/settings 取配置时）：

```python
from fd_line_auth import LineTokenSettings, verify_line_token

settings = LineTokenSettings(
    issuer="https://mcp.finddatatech.cloud",
    line="wire",
    public_key_pem=...,
)
identity = verify_line_token(token, settings=settings)
```

环境变量配置（线按约定前缀读）：

```python
from fd_line_auth import settings_from_env

settings = settings_from_env(prefix="FD_INFO", default_line="info")
# 读 FD_INFO_LINE_TOKEN_ISSUER / _LINE / _PUBLIC_KEY_PEM / _JWKS_URI
```

失败一律抛 `LineTokenRejected`，原因码是稳定契约（见 `LineTokenRejected.*`）。

## 安全面（不可逐线分叉）

- TTL 上限 600 秒（与网关一致，两边各守一次）
- 原因码集合固定；`wrong_audience` 与 `wrong_source` 对外同码
- 可接受算法集合固定（ES256 / RS256 / EdDSA）
- 校验顺序：验签 → iss/aud → TTL → source
- 缺公钥 = 失败关闭，不回退放行

## 测试

```bash
python -m pytest tests -q
```
