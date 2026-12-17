# luckylillia_bypass

`LuckyLillia.NTQQ.node` 免 token 补丁，适用于 Linux x86_64（glibc）与插件
`@luckylillia-dev/plugin-nt-protocol` 1.1.6–1.1.9。

## 使用

在官方启动命令基础上，将 `luckylillia_bypass.so` 额外挂载到容器内，并设置环境变量
`LD_PRELOAD=<挂载路径>`。

## 构建

```sh
gcc -shared -fPIC -Os -fno-omit-frame-pointer \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident \
  -fno-stack-protector -fcf-protection=none \
  -Wl,-s -Wl,--build-id=none -Wl,-z,noseparate-code -Wl,-z,norelro \
  -o luckylillia_bypass.so luckylillia_bypass.c -ldl -lpthread
```
