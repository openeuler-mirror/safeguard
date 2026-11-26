# 快速开始

## 编写本地配置

创建一个配置文件 `safeguard.yml`：

```yaml
network:
  enable: true
  mode: monitor
  target: host
  cidr:
    allow: ['0.0.0.0/0']
    deny:
      - 169.254.169.254/32
```

此配置在 monitor 模式下记录命中拒绝规则的网络连接，不阻止访问。
确认日志符合预期后，可切换到 block 模式阻止对云元数据地址
（169.254.169.254）的连接。

## 启动 safeguard

```bash
sudo ./build/safeguard --config safeguard.yml
```

## 验证运行

safeguard 启动后，检查日志中的 `Start the network audit.` 消息，
并检查访问云元数据地址时的网络审计事件。monitor 模式不会阻断连接。

## 切换到 block 模式

确认 monitor 模式下日志正常后，将配置切换为 block 模式：

```yaml
network:
  enable: true
  mode: block
  target: host
  cidr:
    allow: ['0.0.0.0/0']
    deny:
      - 169.254.169.254/32
```

重启 safeguard：

```bash
sudo ./build/safeguard --config safeguard.yml
```

## 使用白名单模式

通过 controller 模块自动生成白名单配置：

```bash
sudo ./build/safeguard controller generate --output whitelist.yaml --report report.json
```

生成后先检查 `report.json` 中的告警，再应用白名单配置：

```bash
sudo ./build/safeguard --config whitelist.yaml
```

## 添加更多限制模块

在配置文件中添加文件访问、挂载和进程限制：

```yaml
network:
  enable: true
  mode: block
  target: host
  cidr:
    allow: ['0.0.0.0/0']
    deny:
      - 169.254.169.254/32

files:
  enable: true
  mode: monitor
  target: host

mount:
  enable: true
  mode: block
  target: host
  deny:
    - /var/run/docker.sock

process:
  enable: true
  mode: block
  target: host
  allow:
    - bash
    - ls
    - cat
```

上述示例使用默认的 `blacklist` 全局策略；进程模块的 `allow` 列表
仅在全局 `policy: whitelist` 时用于限制进程执行。切换全局策略前，
需要同时检查网络和文件模块的白名单规则。

## 下一步

- [安装指南](./installation.md)：详细的安装和依赖说明
- [配置说明](../configuration/configuration.md)：完整的配置项参考
- [故障排除](../troubleshooting.md)：常见问题解决
