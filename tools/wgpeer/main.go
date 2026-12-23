// A receive-only WireGuard peer for the disposable Windows integration lab.
// Its only UDP socket binds numeric loopback. No forwarding or OS TUN.
package main

import (
 "bufio"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/base64"
 "encoding/binary"
 "encoding/hex"
 "fmt"
 "net"
 "os"
 "sync"
 "time"
 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun/tuntest"
)

type localBind struct {
 sync.Mutex
 sock *net.UDPConn
 parser conn.Bind
}
func (b *localBind) BatchSize() int { return 1 }
func (b *localBind) SetMark(uint32) error { return nil }
func (b *localBind) ParseEndpoint(s string)(conn.Endpoint,error){return b.parser.ParseEndpoint(s)}
func (b *localBind) Open(p uint16)([]conn.ReceiveFunc,uint16,error){
 b.Lock(); defer b.Unlock()
 s,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:int(p)})
 if err!=nil {return nil,0,err}
 b.sock=s
 read:=func(pkts [][]byte,sizes []int,eps []conn.Endpoint)(int,error){
  n,addr,e:=s.ReadFromUDP(pkts[0]);if e!=nil{return 0,e}
  if !addr.IP.IsLoopback(){return 0,fmt.Errorf("nonlocal source")}
  ep,e:=b.ParseEndpoint(addr.String());if e!=nil{return 0,e}
  eps[0]=ep;sizes[0]=n;return 1,nil
 }
 return []conn.ReceiveFunc{read},uint16(s.LocalAddr().(*net.UDPAddr).Port),nil
}
func (b *localBind) Close()error{
 b.Lock();defer b.Unlock()
 if b.sock==nil{return nil}
 err:=b.sock.Close();b.sock=nil;return err
}
func (b *localBind) Send(bufs [][]byte,ep conn.Endpoint)error{
 a,err:=net.ResolveUDPAddr("udp4",ep.DstToString())
 if err!=nil||!a.IP.IsLoopback(){return fmt.Errorf("nonlocal endpoint")}
 b.Lock();defer b.Unlock()
 if b.sock==nil{return net.ErrClosed}
 for _,p:=range bufs{if _,e:=b.sock.WriteToUDP(p,a);e!=nil{return e}}
 return nil
}
func must(e error){if e!=nil{panic("fixture initialization failed")}}
func main(){
 if os.Getenv("RUNNER_ENVIRONMENT")!="github-hosted" || os.Getenv("GITHUB_JOB")!="windows-service" || len(os.Args)!=2 {os.Exit(2)}
 time.AfterFunc(110*time.Second,func(){os.Exit(3)})
 if os.Args[1]=="installed"{installed();return}
 client,e:=ecdh.X25519().GenerateKey(rand.Reader);must(e)
 server,e:=ecdh.X25519().GenerateKey(rand.Reader);must(e)
 t:=tuntest.NewChannelTUN()
 bind:=&localBind{parser:conn.NewDefaultBind()}
 dev:=device.NewDevice(t.TUN(),bind,device.NewLogger(device.LogLevelSilent,""))
 defer dev.Close()
 must(dev.IpcSet("private_key="+hex.EncodeToString(server.Bytes())+"\npublic_key="+hex.EncodeToString(client.PublicKey().Bytes())+"\nallowed_ip=10.253.241.3/32\n"))
 must(dev.Up())
 bind.Lock()
 port:=bind.sock.LocalAddr().(*net.UDPAddr).Port
 bind.Unlock()
 f,e:=os.OpenFile(os.Args[1],os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);must(e)
 _,e=fmt.Fprintf(f,"[Interface]\nPrivateKey = %s\nAddress = 10.253.241.3/32\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 10.253.241.2/32\n",base64.StdEncoding.EncodeToString(client.Bytes()),base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()),port)
 must(e);must(f.Close())
 fmt.Println("READY")
 in:=bufio.NewScanner(os.Stdin)
 for in.Scan(){
  if in.Text()!="read"{return}
  select {
  case packet:=<-t.Inbound:
   if len(packet)!=29 || packet[0]!=69 || packet[9]!=17 || binary.BigEndian.Uint32(packet[12:16])!=0x0afdf103 || binary.BigEndian.Uint32(packet[16:20])!=0x0afdf102 {
    fmt.Println("UNEXPECTED")
   } else {fmt.Printf("%d %d %d\n",binary.BigEndian.Uint16(packet[20:22]),binary.BigEndian.Uint16(packet[22:24]),packet[28])}
  case <-time.After(1000*time.Millisecond):fmt.Println("EMPTY")
  }
 }
}
