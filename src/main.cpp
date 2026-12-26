#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <fstream>
#include <future>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <curl/curl.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <netioapi.h>
#include <commdlg.h>
#include <shellapi.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#endif
using Clock=std::chrono::steady_clock;
struct Check{std::string name,state,reason;long ms=-1;};
struct Report{std::string diagnosis,confidence;std::vector<Check> checks;bool target_ok=false;};
struct Route{int family;std::string gateway;};
struct Routes{std::vector<Route> rows;bool complete=false;};
long elapsed(Clock::time_point t){return long(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-t).count());}
std::string host(std::string s){
 while(!s.empty()&&std::isspace(static_cast<unsigned char>(s.front())))s.erase(s.begin());while(!s.empty()&&std::isspace(static_cast<unsigned char>(s.back())))s.pop_back();if(!s.empty()&&s.back()=='.')s.pop_back();
 if(s.empty()||s.size()>253)throw std::runtime_error("Enter an ASCII hostname (or IDNA A-label) only");
 size_t start=0;for(size_t i=0;i<=s.size();++i){if(i==s.size()||s[i]=='.'){if(i-start<1||i-start>63||s[start]=='-'||s[i-1]=='-')throw std::runtime_error("Invalid hostname");start=i+1;}else{unsigned char c=s[i];if(c>=128||!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'))throw std::runtime_error("Invalid hostname");s[i]=char(std::tolower(c));}}
 return s;}
std::string ip4hex(const std::string&s){if(s.size()!=8||s.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos)throw std::runtime_error("invalid gateway");unsigned long v=std::stoul(s,nullptr,16);if(!v)return {};std::ostringstream o;for(int i=0;i<4;++i){if(i)o<<'.';o<<((v>>(i*8))&255);}return o.str();}
std::vector<Route> proc4(std::istream&f){std::vector<Route> out;std::string l;std::getline(f,l);for(int i=0;i<4096&&std::getline(f,l);++i){std::istringstream s(l);std::string iface,dest,gateway,flags,ref,use,metric,mask;if(!(s>>iface>>dest>>gateway>>flags>>ref>>use>>metric>>mask))continue;try{unsigned long fl=std::stoul(flags,nullptr,16);if(dest=="00000000"&&mask=="00000000"&&(fl&1)&&!(fl&0x200))out.push_back({4,ip4hex(gateway)});}catch(...){}}return out;}
std::vector<Route> proc6(std::istream&f){std::vector<Route> out;std::string l;for(int i=0;i<4096&&std::getline(f,l);++i){std::istringstream s(l);std::string dest,prefix,source,sourceplen,next,metric,ref,use,flags,dev;if(!(s>>dest>>prefix>>source>>sourceplen>>next>>metric>>ref>>use>>flags>>dev))continue;try{unsigned long fl=std::stoul(flags,nullptr,16);if(dest!=std::string(32,'0')||prefix!="00"||source!=std::string(32,'0')||sourceplen!="00"||!(fl&1)||(fl&0x200)||next.size()!=32||next.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos)continue;std::string gw;if(next!=std::string(32,'0')){for(int j=0;j<8;++j){if(j)gw+=':';gw+=next.substr(j*4,4);}if(dev.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-")!=std::string::npos)continue;gw+="%"+dev;}out.push_back({6,gw});}catch(...){}}return out;}
Routes discover(){Routes r;
#ifdef _WIN32
 PMIB_IPFORWARD_TABLE2 t=nullptr;if(GetIpForwardTable2(AF_UNSPEC,&t)!=NO_ERROR)return r;for(ULONG i=0;i<t->NumEntries&&i<4096;++i){auto&row=t->Table[i];if(row.DestinationPrefix.PrefixLength!=0)continue;char buf[INET6_ADDRSTRLEN]{};if(row.NextHop.si_family==AF_INET){auto a=row.NextHop.Ipv4.sin_addr;if(a.s_addr)InetNtopA(AF_INET,&a,buf,sizeof buf);r.rows.push_back({4,buf});}else if(row.NextHop.si_family==AF_INET6){auto a=row.NextHop.Ipv6.sin6_addr;std::string gw;if(!IN6_IS_ADDR_UNSPECIFIED(&a)&&InetNtopA(AF_INET6,&a,buf,sizeof buf)){gw=buf;if(row.NextHop.Ipv6.sin6_scope_id)gw+="%"+std::to_string(row.NextHop.Ipv6.sin6_scope_id);}r.rows.push_back({6,gw});}}r.complete=t->NumEntries<=4096;FreeMibTable(t);
#elif defined(__linux__)
 std::ifstream a("/proc/net/route"),b("/proc/net/ipv6_route");if(a)r.rows=proc4(a);if(b){auto v=proc6(b);r.rows.insert(r.rows.end(),v.begin(),v.end());}
 // proc does not expose every policy/VPN table. Never infer absence conclusively.
 r.complete=false;
#endif
 return r;}
Check ping_gateway(const Routes&r,std::atomic<bool>&cancel){auto t=Clock::now();int attempted=0;for(auto&x:r.rows){if(cancel)break;if(x.gateway.empty()||attempted>=3)continue;
#ifdef _WIN32
 if(x.family!=4)continue;IPAddr addr{};if(InetPtonA(AF_INET,x.gateway.c_str(),&addr)!=1)continue;HANDLE h=IcmpCreateFile();if(h==INVALID_HANDLE_VALUE)continue;++attempted;char payload[]="probe";std::vector<unsigned char> reply(sizeof(ICMP_ECHO_REPLY)+sizeof payload+16);DWORD n=IcmpSendEcho(h,addr,payload,sizeof payload,nullptr,reply.data(),DWORD(reply.size()),1200);bool ok=n&&reinterpret_cast<ICMP_ECHO_REPLY*>(reply.data())->Status==IP_SUCCESS;IcmpCloseHandle(h);if(ok)return {"gateway","ok","icmp_reply",elapsed(t)};
#elif defined(__linux__)
 const char*bin=nullptr;for(auto path:{"/usr/bin/ping","/bin/ping"})if(access(path,X_OK)==0){bin=path;break;}if(!bin)continue;++attempted;auto flag=x.family==4?"-4":"-6";const char* address=x.gateway.c_str();pid_t p=fork();if(p==0){int fd=open("/dev/null",O_RDWR);if(fd>=0){dup2(fd,STDIN_FILENO);dup2(fd,STDOUT_FILENO);dup2(fd,STDERR_FILENO);if(fd>2)close(fd);}execl(bin,bin,flag,"-c","1","-W","1",address,(char*)nullptr);_exit(127);}if(p<0)continue;auto end=Clock::now()+std::chrono::seconds(2);int st=0;bool finished=false;while(Clock::now()<end&&!cancel){auto n=waitpid(p,&st,WNOHANG);if(n==p){finished=true;break;}if(n<0){finished=true;st=-1;break;}std::this_thread::sleep_for(std::chrono::milliseconds(25));}if(!finished){kill(p,SIGKILL);waitpid(p,&st,0);}if(finished&&st>=0&&WIFEXITED(st)&&WEXITSTATUS(st)==0)return {"gateway","ok","icmp_reply",elapsed(t)};
#endif
 }return {"gateway",attempted?"unknown":"unavailable",cancel?"cancelled":attempted?"no_icmp_reply":"no_gateway_or_probe",attempted?elapsed(t):-1};}
std::atomic<bool> dns_busy{false};
Check dns(const std::string&h,const std::string&label,int sec,std::atomic<bool>&cancel){auto t=Clock::now();if(cancel)return {label,"unknown","cancelled"};bool expected=false;if(!dns_busy.compare_exchange_strong(expected,true))return {label,"unavailable","resolver_busy"};
 auto job=std::make_shared<std::promise<int>>();auto future=job->get_future();try{std::thread([h,job]{addrinfo hints{};hints.ai_socktype=SOCK_STREAM;addrinfo*result=nullptr;int code=getaddrinfo(h.c_str(),"443",&hints,&result);if(result)freeaddrinfo(result);dns_busy=false;job->set_value(code);}).detach();}catch(...){dns_busy=false;throw;}
 auto end=t+std::chrono::seconds(sec);while(!cancel&&Clock::now()<end){if(future.wait_for(std::chrono::milliseconds(25))==std::future_status::ready){int code=future.get();return {label,code?"failed":"ok",!code?"resolved":code==EAI_NONAME?"name_not_found":"dns_error",elapsed(t)};}}
 return {label,"unknown",cancel?"cancelled":"dns_timeout",elapsed(t)};}
struct CurlContext{std::atomic<bool>*cancel;size_t headers=0;};
size_t headers(char*,size_t a,size_t b,void*p){auto*c=static_cast<CurlContext*>(p);if(a&&b>65536/a)return 0;size_t n=a*b;if(n>65536-c->headers)return 0;c->headers+=n;return n;}
size_t discard(char*,size_t a,size_t b,void*){return a*b;}
int progress(void*p,curl_off_t,curl_off_t,curl_off_t,curl_off_t){return *static_cast<CurlContext*>(p)->cancel?1:0;}
Check https(const std::string&h,const std::string&label,int sec,std::atomic<bool>&cancel){auto t=Clock::now();if(cancel)return {label,"unknown","cancelled"};
 if(!(curl_version_info(CURLVERSION_NOW)->features&CURL_VERSION_ASYNCHDNS))return {label,"unavailable","curl_resolver_not_bounded"};
 CURL*c=curl_easy_init();if(!c)return {label,"unavailable","curl_init_failed"};CurlContext ctx{&cancel};std::string url="https://"+h+"/";
 curl_easy_setopt(c,CURLOPT_URL,url.c_str());curl_easy_setopt(c,CURLOPT_NOBODY,1L);curl_easy_setopt(c,CURLOPT_FOLLOWLOCATION,0L);curl_easy_setopt(c,CURLOPT_PROXY,"");curl_easy_setopt(c,CURLOPT_NETRC,CURL_NETRC_IGNORED);curl_easy_setopt(c,CURLOPT_SSL_VERIFYPEER,1L);curl_easy_setopt(c,CURLOPT_SSL_VERIFYHOST,2L);curl_easy_setopt(c,CURLOPT_NOSIGNAL,1L);curl_easy_setopt(c,CURLOPT_CONNECTTIMEOUT_MS,long(sec*1000));curl_easy_setopt(c,CURLOPT_TIMEOUT_MS,long(sec*1000));curl_easy_setopt(c,CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_1_1);curl_easy_setopt(c,CURLOPT_USERAGENT,"FixMyInternet/0.2");curl_easy_setopt(c,CURLOPT_HEADERFUNCTION,headers);curl_easy_setopt(c,CURLOPT_HEADERDATA,&ctx);curl_easy_setopt(c,CURLOPT_WRITEFUNCTION,discard);curl_easy_setopt(c,CURLOPT_XFERINFOFUNCTION,progress);curl_easy_setopt(c,CURLOPT_XFERINFODATA,&ctx);curl_easy_setopt(c,CURLOPT_NOPROGRESS,0L);
#if LIBCURL_VERSION_NUM >= 0x075500
 curl_easy_setopt(c,CURLOPT_PROTOCOLS_STR,"https");
#else
 curl_easy_setopt(c,CURLOPT_PROTOCOLS,CURLPROTO_HTTPS);
#endif
 CURLcode code=curl_easy_perform(c);long status=0;curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&status);curl_easy_cleanup(c);if(cancel)return {label,"unknown","cancelled",elapsed(t)};
 if(code==CURLE_OK&&status>=100&&status<=599)return {label,"ok","http_"+std::to_string(status),elapsed(t)};
 std::string why=code==CURLE_PEER_FAILED_VERIFICATION?"certificate_verification_failed":code==CURLE_OPERATION_TIMEDOUT?"https_timeout":code==CURLE_COULDNT_RESOLVE_HOST?"dns_error":code==CURLE_COULDNT_CONNECT?"connection_failed":code==CURLE_SSL_CONNECT_ERROR?"tls_handshake_failed":code==CURLE_WRITE_ERROR?"response_header_limit_or_io":"https_error";return {label,"failed",why,elapsed(t)};}
Report classify(std::vector<Check> c){Report r{"No conclusive diagnosis; compare another device and selected independent hostname.","low",std::move(c),false};auto find=[&](std::string name){for(auto&x:r.checks)if(x.name==name)return x;return Check{name,"unavailable","not_run"};};auto target=find("target_https"),control=find("control_https"),route=find("default_route");
 if(target.state=="ok"){r.target_ok=true;r.diagnosis="Target responded over verified HTTPS. HTTP status does not establish service health.";r.confidence="high";}
 else if(target.reason=="certificate_verification_failed"){r.diagnosis="TLS certificate verification failed; clock, certificate or interception may be relevant. Verification remains enabled.";r.confidence="medium";}
 else if(control.state=="ok"){r.diagnosis="Independent comparison responded; a target-specific name, service or routing issue is possible.";r.confidence="medium";}
 else if(route.reason=="no_default_route"){r.diagnosis="No default route was observed; check local link/router, considering policy routes.";r.confidence="medium";}return r;}
Report diagnose(const std::string&t,const std::string&control,int sec,std::atomic<bool>&cancel){auto routes=discover();std::vector<Check> checks;checks.push_back({"default_route",!routes.rows.empty()?"ok":routes.complete?"failed":"unavailable",!routes.rows.empty()?"route_present":routes.complete?"no_default_route":"route_query_partial_or_unavailable"});if(!cancel)checks.push_back(ping_gateway(routes,cancel));if(!cancel)checks.push_back(dns(t,"target_dns",sec,cancel));if(!cancel)checks.push_back(https(t,"target_https",sec,cancel));if(!control.empty()&&!cancel)checks.push_back(dns(control,"control_dns",sec,cancel));if(!control.empty()&&!cancel)checks.push_back(https(control,"control_https",sec,cancel));if(cancel)checks.push_back({"session","unknown","cancelled"});return classify(std::move(checks));}
std::string quote(const std::string&s){std::string r="\"";for(char c:s){if(c=='"'||c=='\\')r+='\\';r+=c;}return r+'"';}
std::string json(const Report&r){std::ostringstream o;o<<"{\"schema\":1,\"diagnosis\":"<<quote(r.diagnosis)<<",\"confidence\":"<<quote(r.confidence)<<",\"checks\":[";bool comma=false;for(auto&x:r.checks){if(comma)o<<',';comma=true;o<<"{\"name\":"<<quote(x.name)<<",\"state\":"<<quote(x.state)<<",\"reason\":"<<quote(x.reason)<<",\"milliseconds\":"<<(x.ms<0?"null":std::to_string(x.ms))<<'}';}o<<"]}";return o.str();}
std::string plain(const Report&r){std::ostringstream o;o<<r.diagnosis<<"\nConfidence: "<<r.confidence<<"\n";for(auto&x:r.checks)o<<x.name<<"  "<<x.state<<"  "<<x.reason<<(x.ms>=0?"  "+std::to_string(x.ms)+" ms":"")<<'\n';return o.str();}
#ifdef _WIN32
std::string utf8(const wchar_t*s){int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s,-1,nullptr,0,nullptr,nullptr);if(n<=0)return {};std::string r(n,'\0');WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s,-1,r.data(),n,nullptr,nullptr);r.pop_back();return r;}
std::wstring wide(const std::string&s){int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.c_str(),-1,nullptr,0);if(n<=0)return {};std::wstring r(n,L'\0');MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.c_str(),-1,r.data(),n);r.pop_back();return r;}
HWND targetBox,controlBox,timeBox,outBox,goButton,stopButton,saveButton,copyButton;std::thread worker;std::atomic<bool> stopFlag{false};Report last;bool running=false,haveReport=false;
std::wstring getText(HWND h){int n=GetWindowTextLengthW(h);std::wstring s(n+1,L'\0');GetWindowTextW(h,s.data(),n+1);s.resize(n);return s;}
void show(std::string s){std::string t;for(char c:s){if(c=='\n')t+='\r';t+=c;}auto w=wide(t);SetWindowTextW(outBox,w.c_str());}
void enabled(bool on){running=on;for(HWND h:{targetBox,controlBox,timeBox,goButton})EnableWindow(h,!on);EnableWindow(stopButton,on);EnableWindow(saveButton,!on&&haveReport);EnableWindow(copyButton,!on&&haveReport);}
void save(HWND owner){wchar_t path[32768]{};OPENFILENAMEW f{};f.lStructSize=sizeof f;f.hwndOwner=owner;f.lpstrFilter=L"JSON report\0*.json\0\0";f.lpstrFile=path;f.nMaxFile=32768;f.lpstrDefExt=L"json";f.Flags=OFN_OVERWRITEPROMPT|OFN_NOCHANGEDIR;if(!GetSaveFileNameW(&f))return;HANDLE h=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE){MessageBoxW(owner,L"Cannot create new file. Existing file not overwritten.",L"FixMyInternet",MB_OK|MB_ICONWARNING);return;}auto data=json(last);DWORD n=0;BOOL ok=WriteFile(h,data.data(),DWORD(data.size()),&n,nullptr);CloseHandle(h);if(!ok||n!=data.size())MessageBoxW(owner,L"Report write failed.",L"FixMyInternet",MB_OK|MB_ICONERROR);}
void copy(HWND owner){auto text=wide(plain(last));if(!OpenClipboard(owner))return;if(EmptyClipboard()){auto h=GlobalAlloc(GMEM_MOVEABLE,(text.size()+1)*sizeof(wchar_t));if(h){auto p=GlobalLock(h);if(p){std::memcpy(p,text.c_str(),(text.size()+1)*sizeof(wchar_t));GlobalUnlock(h);if(!SetClipboardData(CF_UNICODETEXT,h))GlobalFree(h);}else GlobalFree(h);}}CloseClipboard();}
LRESULT CALLBACK wnd(HWND w,UINT m,WPARAM wp,LPARAM lp){switch(m){case WM_CREATE:{auto mk=[&](const wchar_t*c,const wchar_t*t,DWORD st,int x,int y,int width,int h,int id=0){auto hnd=CreateWindowExW(0,c,t,WS_CHILD|WS_VISIBLE|st,x,y,width,h,w,(HMENU)(INT_PTR)id,GetModuleHandleW(nullptr),nullptr);SendMessageW(hnd,WM_SETFONT,(WPARAM)GetStockObject(DEFAULT_GUI_FONT),TRUE);return hnd;};mk(L"STATIC",L"FIXMYINTERNET 0.2 | Read-only connection diagnostics",0,16,12,730,24);mk(L"STATIC",L"Target hostname",0,16,45,145,24);targetBox=mk(L"EDIT",L"",WS_BORDER,160,43,440,25,11);mk(L"STATIC",L"Comparison (optional)",0,16,78,145,24);controlBox=mk(L"EDIT",L"",WS_BORDER,160,76,440,25,12);mk(L"STATIC",L"Stage timeout (s)",0,16,111,145,24);timeBox=mk(L"EDIT",L"6",WS_BORDER,160,109,80,25,13);goButton=mk(L"BUTTON",L"Diagnose",0,255,109,110,27,14);stopButton=mk(L"BUTTON",L"Cancel",0,375,109,80,27,15);saveButton=mk(L"BUTTON",L"Save JSON",0,465,109,100,27,16);copyButton=mk(L"BUTTON",L"Copy summary",0,575,109,120,27,17);outBox=mk(L"EDIT",L"Enter hostnames. No probes start automatically. Selected HTTPS hosts and local gateway only.",WS_BORDER|ES_MULTILINE|ES_READONLY|WS_VSCROLL,16,152,730,395,18);enabled(false);return 0;}
 case WM_SIZE:if(outBox)MoveWindow(outBox,16,152,std::max(100,int(LOWORD(lp))-32),std::max(100,int(HIWORD(lp))-168),TRUE);return 0;
 case WM_COMMAND:switch(LOWORD(wp)){case 14:if(!running){try{auto t=host(utf8(getText(targetBox).c_str()));auto raw=utf8(getText(controlBox).c_str());auto c=raw.empty()?std::string{}:host(raw);if(!c.empty()&&c==t)throw std::runtime_error("Choose a distinct comparison hostname");auto val=getText(timeBox);size_t pos=0;int sec=std::stoi(val,&pos);if(pos!=val.size()||sec<1||sec>20)throw std::runtime_error("Timeout 1..20 seconds");stopFlag=false;haveReport=false;enabled(true);show("Checking local route, gateway, DNS and verified HTTPS...");worker=std::thread([t,c,sec,w]{try{last=diagnose(t,c,sec,stopFlag);PostMessageW(w,WM_APP+1,0,0);}catch(...){PostMessageW(w,WM_APP+1,1,0);}});}catch(const std::exception&e){MessageBoxW(w,wide(e.what()).c_str(),L"FixMyInternet",MB_OK|MB_ICONERROR);}}break;case 15:stopFlag=true;break;case 16:if(haveReport&&!running)save(w);break;case 17:if(haveReport&&!running)copy(w);break;}return 0;
 case WM_APP+1:if(worker.joinable())worker.join();haveReport=!wp;enabled(false);show(wp?"Diagnostic query failed.":plain(last));return 0;
 case WM_CLOSE:stopFlag=true;if(worker.joinable())worker.join();DestroyWindow(w);return 0;case WM_DESTROY:PostQuitMessage(0);return 0;}return DefWindowProcW(w,m,wp,lp);}
int gui(){WNDCLASSW c{};c.lpfnWndProc=wnd;c.hInstance=GetModuleHandleW(nullptr);c.lpszClassName=L"FixMyInternetNative";c.hCursor=LoadCursorW(nullptr,IDC_ARROW);c.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);if(!RegisterClassW(&c))return 2;HWND w=CreateWindowW(c.lpszClassName,L"FixMyInternet 0.2",WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,810,620,nullptr,nullptr,c.hInstance,nullptr);if(!w)return 2;ShowWindow(w,SW_SHOW);MSG msg;while(GetMessageW(&msg,nullptr,0,0)>0){TranslateMessage(&msg);DispatchMessageW(&msg);}return 0;}
#else
int gui(){std::cerr<<"Native GUI currently Windows only; use CLI.\n";return 2;}
#endif
void check(bool v,const char*m){if(!v)throw std::runtime_error(m);}
void selftest(){check(host(" Example.COM. ")=="example.com","host normalizes");for(auto s:{"https://example.com","a..b","-bad","bad-","x@y","a/b","a?b","foo:443"}){bool rejected=false;try{host(s);}catch(...){rejected=true;}check(rejected,"invalid host rejected");}
 std::istringstream v4("Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 010200C0 0003 0 0 100 00000000\neth0 00000000 010200C0 0203 0 0 100 00000000\n");auto r4=proc4(v4);check(r4.size()==1&&r4[0].gateway=="192.0.2.1","proc4");std::istringstream v6("00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000001 00000000 00000000 00000001 eth0\n00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000001 00000000 00000000 00200200 lo\n");auto r6=proc6(v6);check(r6.size()==1&&r6[0].family==6,"proc6");
 auto a=classify({{"target_https","ok","http_503",10}});check(a.target_ok&&a.confidence=="high","HTTP response not health");check(classify({{"target_https","failed","certificate_verification_failed"}}).confidence=="medium","certificate");check(classify({{"target_https","failed","connection_failed"},{"control_https","ok","http_200"}}).confidence=="medium","control");check(classify({{"gateway","unknown","no_icmp_reply"}}).confidence=="low","ping uncertainty");check(json(a).find("192.0.2")==std::string::npos,"redaction");std::atomic<bool>c{true};check(dns("localhost","target_dns",1,c).reason=="cancelled","cancel before DNS");std::cout<<"Self-test passed (17 assertions)\n";}
int run(std::vector<std::string>a){try{if(a.empty()){
#ifdef _WIN32
 return gui();
#else
 a.push_back("--help");
#endif
 }if(a[0]=="--help"){std::cout<<"fixmyinternet HOST [--control HOST --timeout 1..20 --json] | --gui | --self-test\n";return 0;}if(a[0]=="--self-test"){selftest();return 0;}if(a[0]=="--gui"||a[0]=="gui")return gui();auto target=host(a[0]);std::string control;int sec=6;bool j=false;for(size_t i=1;i<a.size();++i){if(a[i]=="--json")j=true;else if(a[i]=="--control"&&i+1<a.size())control=host(a[++i]);else if(a[i]=="--timeout"&&i+1<a.size()){auto s=a[++i];size_t pos=0;sec=std::stoi(s,&pos);if(pos!=s.size())throw std::runtime_error("Timeout integer");}else throw std::runtime_error("Unknown option");}if(sec<1||sec>20||target==control)throw std::runtime_error("Timeout 1..20 and distinct comparison hostname");std::atomic<bool>cancel{false};auto r=diagnose(target,control,sec,cancel);std::cout<<(j?json(r):plain(r))<<'\n';return r.target_ok?0:1;}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 2;}}
int entry(int argc,char**argv){if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)return 2;std::vector<std::string>a;
#ifdef _WIN32
 WSADATA ws{};if(WSAStartup(MAKEWORD(2,2),&ws)!=0)return 2;int n=0;auto v=CommandLineToArgvW(GetCommandLineW(),&n);if(v){for(int i=1;i<n;++i)a.push_back(utf8(v[i]));LocalFree(v);}else return 2;
#else
 for(int i=1;i<argc;++i)a.emplace_back(argv[i]);
#endif
 int code=run(a);if(!dns_busy){curl_global_cleanup();
#ifdef _WIN32
 WSACleanup();
#endif
 }return code;}

#if defined(_WIN32) && defined(DESKTOP_ENTRY)
int WINAPI WinMain(HINSTANCE,HINSTANCE,LPSTR,int){return entry(0,nullptr);}
#else
int main(int argc,char**argv){return entry(argc,argv);}
#endif
