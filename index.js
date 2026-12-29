const http=require('http'),net=require('net'),crypto=require('crypto');
const PORT=process.env.PORT||8080;
const UUID=process.env.UUID||'123e4567-e89b-12d3-a456-426614174000';
function uuidBytes(u){return Buffer.from(u.replace(/-/g,''),'hex')}
const server=http.createServer((req,res)=>{
  if(req.url==='/'||req.url.startsWith('/?')){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok')}
  if(req.url==='/sub'){
    const us=process.env.US_DOMAIN,sg=process.env.SG_DOMAIN;
    const mk=(d,label)=>`vless://${UUID}@${d}:443?encryption=none&security=tls&type=ws&host=${d}&path=%2Fws#${encodeURIComponent(label)}`;
    let lines=[];
    if(us)lines.push(mk(us,'美国加利福尼亚机房'));
    if(sg)lines.push(mk(sg,'新加坡机房'));
    if(!lines.length&&process.env.RAILWAY_PUBLIC_DOMAIN)lines.push(mk(process.env.RAILWAY_PUBLIC_DOMAIN,process.env.LABEL||'节点'));
    res.writeHead(200,{'Content-Type':'text/plain'});return res.end(Buffer.from(lines.join('\n')).toString('base64'));
  }
  if(req.url==='/clash'){
    const us=process.env.US_DOMAIN,sg=process.env.SG_DOMAIN;
    const proxy=(name,d)=>`  - name: "${name}"\n    type: vless\n    server: ${d}\n    port: 443\n    uuid: ${UUID}\n    network: ws\n    tls: true\n    udp: false\n    servername: ${d}\n    ws-opts:\n      path: /ws\n      max-early-data: 2048\n      early-data-header-name: Sec-WebSocket-Protocol\n      headers:\n        Host: ${d}`;
    const warp=`  - name: "WARP"\n    type: wireguard\n    server: engage.cloudflareclient.com\n    port: 2408\n    ip: 172.16.0.2\n    ipv6: 2606:4700:110:8bb6:a3c:76ba:a2bd:82fd\n    private-key: UNJuN5oqYqt+RvnISqxBMneMam2GdOq/y/jw9+ZUvlo=\n    public-key: bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n    udp: true\n    mtu: 1280\n    dns:\n      - 1.1.1.1`;
    const prisma='tnbfy0pfkrcw95g69wed2rsb.sin.prisma.build';
    const tokyo='ir8elvci5qvybqi8c6dk5kjt.nrt.prisma.build';
    const cloady='capybara-node-ix4sdyfd-rapid-canyon-16.cloady.cc';
    const yaml=`mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: false\nproxies:\n${proxy('Prisma-Tokyo',tokyo)}\n${proxy('Prisma-SG',prisma)}\n${proxy('Railway-US',us)}\n${proxy('Railway-SG',sg)}\nproxy-groups:\n  - name: "AUTO"\n    type: url-test\n    url: https://cp.cloudflare.com/generate_204\n    interval: 300\n    tolerance: 50\n    proxies:\n      - "Prisma-Tokyo"\n      - "Prisma-SG"\n      - "Railway-US"\n      - "Railway-SG"\n  - name: "PROXY"\n    type: select\n    proxies:\n      - "AUTO"\n      - "Prisma-Tokyo"\n      - "Prisma-SG"\n      - "Railway-US"\n      - "Railway-SG"\nrules:\n  - DOMAIN-KEYWORD,muse,DIRECT\n  - DOMAIN-SUFFIX,meta.ai,DIRECT\n  - DOMAIN-SUFFIX,facebook.com,DIRECT\n  - GEOIP,CN,DIRECT\n  - MATCH,PROXY\n`;
    res.writeHead(200,{'Content-Type':'text/yaml'});return res.end(yaml);
  }
  res.writeHead(404);res.end('not found');
});
server.on('upgrade',(req,socket)=>{
  if(!req.url.startsWith('/ws'))return socket.destroy();
  const key=req.headers['sec-websocket-key'];
  const accept=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.setNoDelay(true);
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
  const pingTimer=setInterval(()=>{try{socket.write(Buffer.from([0x89,0]))}catch(e){}},25000);
  socket.on('close',()=>clearInterval(pingTimer));
  let buf=Buffer.alloc(0),remote=null,headerDone=false;
  function sendFrame(data){
    let h;const len=data.length;
    if(len<126){h=Buffer.from([0x82,len])}
    else if(len<65536){h=Buffer.alloc(4);h[0]=0x82;h[1]=126;h.writeUInt16BE(len,2)}
    else{h=Buffer.alloc(10);h[0]=0x82;h[1]=127;h.writeBigUInt64BE(BigInt(len),2)}
    socket.write(Buffer.concat([h,data]));
  }
  socket.on('data',chunk=>{
    buf=Buffer.concat([buf,chunk]);
    while(true){
      if(buf.length<2)return;
      const op=buf[0]&0x0f;let len=buf[1]&0x7f,off=2;
      if(len===126){if(buf.length<4)return;len=buf.readUInt16BE(2);off=4}
      else if(len===127){if(buf.length<10)return;len=Number(buf.readBigUInt64BE(2));off=10}
      const masked=(buf[1]&0x80)!==0;let mask;
      if(masked){if(buf.length<off+4)return;mask=buf.slice(off,off+4);off+=4}
      if(buf.length<off+len)return;
      let payload=Buffer.from(buf.slice(off,off+len));buf=buf.slice(off+len);
      if(masked)for(let i=0;i<payload.length;i++)payload[i]^=mask[i%4];
      if(op===8)return socket.end();
      if(op===9){try{socket.write(Buffer.from([0x8a,0]))}catch(e){} continue}
      if(op!==2&&op!==1&&op!==0)continue;
      handlePayload(payload);
    }
  });
  function handlePayload(payload){
      if(!headerDone){
        // VLESS: ver(1) uuid(16) addonLen(1) addon cmd(1) port(2) addrType(1) addr
        if(payload.length<24)return socket.destroy();
        if(!payload.slice(1,17).equals(uuidBytes(UUID)))return socket.destroy();
        let p=17;const addon=payload[p++];p+=addon;
        const cmd=payload[p++];const port=payload.readUInt16BE(p);p+=2;
        const type=payload[p++];let host;
        if(type===1){host=[...payload.slice(p,p+4)].join('.');p+=4}
        else if(type===2){const l=payload[p++];host=payload.slice(p,p+l).toString();p+=l}
        else if(type===3){host=payload.slice(p,p+16).toString('hex').replace(/(.{4})/g,'$1:').slice(0,-1);p+=16}
        else return socket.destroy();
        if(cmd!==1)return socket.destroy();
        headerDone=true;
        const rest=payload.slice(p);
        sendFrame(Buffer.from([payload[0],0]));
        remote=net.connect(port,host,()=>{remote.setNoDelay(true);if(rest.length)remote.write(rest)});
        remote.on('data',d=>sendFrame(d));
        remote.on('error',()=>socket.destroy());
        remote.on('close',()=>socket.end());
      }else if(remote){remote.write(payload)}
  }
  // WebSocket early-data: VLESS header arrives base64url in Sec-WebSocket-Protocol, saves one RTT
  const early=req.headers['sec-websocket-protocol'];
  if(early){try{const p=Buffer.from(early.replace(/-/g,'+').replace(/_/g,'/'),'base64');if(p.length)handlePayload(p)}catch(e){}}
  socket.on('error',()=>{if(remote)remote.destroy()});
});
server.listen(PORT,()=>console.log('listening',PORT));
