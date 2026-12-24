# z-for-m8

小米 8（dipper / LineageOS 22.2 / Android 15）深度定制项目。

当前阶段：导入 `device_faker` 基座，先跑通 GitHub Actions 编译和 Magisk 模块打包。

## 基座与许可

- 基座项目：[Seyud/device_faker](https://github.com/Seyud/device_faker)
- 原项目许可：GPL-3.0
- 本仓库保留原始 `LICENSE`、`NOTICES` 及源码版权声明；基于本基座继续开发的代码同样按 GPL-3.0 开源。

## 当前构建

- 工作流：`.github/workflows/build.yml`
- 触发方式：推送到 `main` 或手动执行 `workflow_dispatch`
- 产物：`z-for-m8-module` artifact（Magisk 模块 zip）

## 说明

本阶段暂时保留原基座的模块 ID 和默认行为，先验证编译链路。后续阶段再替换为 `z-for-m8` 自有模块结构、模板配置和群控接口。