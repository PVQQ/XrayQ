from html import escape as esc

def flow(caption,*labels):
    parts=[]
    for s in labels:
        a,_,b=s.partition('~')
        parts.append('<div class="node"><strong>'+a+'</strong><small>'+b+'</small></div>')
    return '<figure><figcaption>'+caption+'</figcaption><div class="path">'+'<i aria-hidden="true">→</i>'.join(parts)+'</div></figure>'
def pair(caption,rows):
    return '<figure><figcaption>'+caption+'</figcaption>'+''.join('<div class="lane"><b>'+x+'</b><span>'+z+'</span><b>'+y+'</b></div>' for x,z,y in rows)+'</figure>'
def sample(s):return '<pre data-lang="示例"><code>'+esc(s)+'</code></pre>'
def note(s):return '<div class="note">'+s+'</div>'

prefaces = [
'''<p class="lead">config.yml 用路径引用路由和出口文件。图中以网站分流为例。</p>'''+flow('图 2　从路由规则找到出口','config.yml~指定 RouteConfigPath','route.json~按次序匹配规则','custom_outbound.json~通过 tag 选择出口')+note('复制 config.yml 不会改变文件路径。测试新路由时，将副本里的 RouteConfigPath 指向测试文件。')+sample('sudo xrayq check -c /etc/XrayQ/candidate.yml'),
'''<p class="lead">在 Xboard 的「节点管理」里配置节点。XrayQ 用服务器通信密钥和节点编号连接面板，无需安装探针。</p>'''+pair('图 3　面板、节点和客户端各做什么',[('XrayQ','拉取　→<small>config / user / alivelist</small>','Xboard'),('客户端','传输　→<small>使用节点的公网地址与服务端口</small>','XrayQ'),('XrayQ','上报　→<small>push / alive</small>','Xboard')])+note('在本机填写面板地址、通信密钥、节点编号和协议。传输方式、flow、服务端口和 TLS 类型由面板下发。迁移时对照订阅检查这些值。'),
'''<p class="lead">拉取和上报可以分别定时。本机填正数时优先使用本机设置。填 0 且启用 UsePanelInterval 时读取面板周期。两边都没指定时使用 UpdatePeriodic。</p>'''+'''<figure><figcaption>图 4　示例时间线 · 拉取 120 秒，上报 30 秒</figcaption><div class="clock"><b>秒</b><span>0</span><span>30</span><span>60</span><span>90</span><span>120</span><b>拉取</b><em>首次</em><span>·</span><span>·</span><span>·</span><em>②</em><b>上报</b><span>·</span><em>发</em><em>发</em><em>发</em><em>①</em></div><p>第 120 秒两件事同时到期。节点先上报流量，再更新用户。上报耗时越久，更新就越晚。</p></figure>'''+sample('UsePanelInterval: true\nPullInterval: 120\nPushInterval: 30\nUpdatePeriodic: 60'),
'''<p class="lead">GeoSite 看域名，GeoIP 看地址。只按域名分流，用 AsIs 就行。<a href="./routing.html">什么时候需要查 IP？</a></p>'''+flow('图 5　RouteOnly 为 true 时的示例','收到 IPv4~客户端只传 IP','读到 TLS SNI~域名用于 GeoSite','选中 IPv6v4_out~仍可能连接原 IPv4')+sample('DisableSniffing: false\nSniffing:\n  DestOverride: ["http", "tls"]\n  RouteOnly: true\n  MetadataOnly: false')+note('<a href="./sniff.html">四种嗅探选项分别影响哪些连接？</a>'),
'''<p class="lead">普通 TLS 需要服务端证书。REALITY 需要密钥对和目标配置。客户端与节点的安全类型必须一致。</p>'''+pair('图 6　哪些值需要填到客户端',[('普通 TLS','节点持有证书链及私钥<small>手机验证证书和域名</small>','域名 / SNI'),('REALITY','节点持有私钥与目标配置<small>手机核对公钥、SNI 和 Short ID</small>','pbk / sni / sid'),('VLESS 加密','节点仅使用 decryption<small>订阅只下发对应的客户端参数</small>','encryption')])+note('Xboard 管理 REALITY 时，新装模板默认关闭本地覆盖。从 REALITY 切换到普通 TLS 直连时，还需配置证书，并更新客户端的安全类型。'),
'''<p class="lead">回落可以把某些请求转给另一个服务，例如本机的网站。</p>'''+flow('图 7　回落规则所在的位置','入口握手~先满足安全要求','VLESS / Trojan~判断是否进入回落','回落后端~按名称、协议、路径选目标')+note('如果 REALITY 握手已经失败，请求就到不了回落这一步。'),
'''<p class="lead">固定限速在面板或 ApiConfig 设置。自动限速只在连续超限后触发，持续时间由 LimitDuration 决定。</p>'''+flow('图 8　WarnTimes 填 2，连续超速三次','第 1 次~累计 1 次','第 2 次~累计 2 次','第 3 次~开始临时限速')+note('开启后还要填限速值和持续时间。中间有一次没超速，就从头计数。')]
