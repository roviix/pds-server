# Roviix 中继：一个 Node 进程，无数据库。TLS 交给前面的反向代理（Caddy / Cloudflare），容器只监听明文 8787。
# 状态只有两个可选的 JSON 文件（PUSH_TOKENS_FILE / MAILBOX_FILE），挂个卷给它们；不给就只在内存里。
# node 直接当 PID 1：它自己接 SIGTERM，收到就把攒着没写的同步落一次盘再退，所以 docker stop 不用等到 SIGKILL。
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=8787 HOST=0.0.0.0
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY *.mjs ./
# 给那两个文件一个 node 写得进去的挂载点：新的命名卷照这里 /data 的属主建（compose 就这样挂，见 ../compose.yaml）。
RUN mkdir -p /data && chown node:node /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8787/healthz || exit 1
USER node
CMD ["node", "relay.mjs"]
