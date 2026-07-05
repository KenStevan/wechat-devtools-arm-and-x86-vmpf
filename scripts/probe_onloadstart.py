import frida, sys, time

LOG = "/tmp/probe_hits.log"
logf = open(LOG, "w", buffering=1)  # line-buffered, real file

def emit(s):
    print(s, flush=True)
    logf.write(s + "\n")

JS = r"""
var fw = Process.findModuleByName("WeChatAppEx Framework") || Process.findModuleByName("WeChatAppEx");
send("[probe] module=" + fw.name + " base=" + fw.base);
var sites = [
  ["OnLoadStart_real_0x4f6cf04", 0x4f6cf04],
  ["OnLoadStart_old_0x4db6914",   0x4db6914],
  ["CDPFilter_0x8433e98",         0x8433e98]
];
sites.forEach(function(p){
  try {
    Interceptor.attach(fw.base.add(p[1]), {
      onEnter: function(){
        send("[probe] HIT " + p[0] + "  x0=" + this.context.x0 + " x1=" + this.context.x1 + " x2=" + this.context.x2);
      }
    });
    send("[probe] attached " + p[0]);
  } catch(e){ send("[probe] FAIL " + p[0] + " : " + e); }
});
send("[probe] ready — 现在请在微信里打开一个小程序");
"""

def on_message(m, d):
    if m["type"] == "send":
        emit("[js] " + str(m["payload"]))
    else:
        emit("[js-err] " + str(m))

s = frida.attach(83983)
sc = s.create_script(JS)
sc.on("message", on_message)
sc.load()
emit("[probe] loaded, streaming... Ctrl+C to stop")
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    s.detach()
