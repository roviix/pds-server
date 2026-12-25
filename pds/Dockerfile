# Roviix 的 PDS：一个 Node 进程，零依赖。TLS 交给前面的反向代理（Caddy / Cloudflare），容器只听明文 8790。
# 反向代理不要改写路径与查询：它们在每个请求的签名里，改了一个字节请求就不算数。
# 数据只在 PDS_DIR（/data）这一个目录里，挂一个卷给它；新的命名卷照这里 /data 的属主建，node 用户写得进去。
# node 直接当 PID 1：收到 SIGTERM 不再接新连接、答完手上的请求再退；写一律「临时文件 → rename」，被 SIGKILL 也不会留半份。
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=8790 HOST=0.0.0.0 PDS_DIR=/data
COPY package.json *.mjs ./
RUN mkdir -p /data && chown node:node /data
VOLUME /data
EXPOSE 8790
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8790/healthz || exit 1
USER node
CMD ["node", "--no-warnings", "pds.mjs"]
