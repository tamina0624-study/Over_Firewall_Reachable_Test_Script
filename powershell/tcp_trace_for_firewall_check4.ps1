# ==== ICMP監視C#コード ====
if (-not ("TcpTtlTracer" -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @"
using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Collections.Concurrent;
using System.Collections.Generic;


public class TcpTtlTracer
{
    public static List<string> IcmpResponders = new List<string>();
    private static bool stopListening = false;
    public static ConcurrentQueue<string> DebugLog = new ConcurrentQueue<string>();
    public static bool thread_started_flg = false;
    public static string reive_IP = "";
    public static Socket icmpSocket =new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);

    public static void StartIcmpListener()
    {
        stopListening = false;
        reive_IP = "";
        thread_started_flg = false;

        ThreadPool.QueueUserWorkItem(_ =>
        {
            try
            {
                if (icmpSocket != null) {
                    icmpSocket.Close();
                    icmpSocket.Dispose();
                }

                icmpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Raw);
                icmpSocket.Bind(new IPEndPoint(IPAddress.Any, 0));
                icmpSocket.ReceiveTimeout = 5000;

                byte[] buffer = new byte[4096];
                EndPoint remoteEP = new IPEndPoint(IPAddress.Any, 0);

                while (!stopListening)
                {
                    try
                    {
                        thread_started_flg = true;
                        int received = icmpSocket.ReceiveFrom(buffer, ref remoteEP);

                        if (received > 0)
                        {
                            int ipHeaderLen = (buffer[0] & 0x0F) * 4;
                            int icmpType = buffer[ipHeaderLen];
                            int icmpCode = buffer[ipHeaderLen + 1];

                            if (icmpType == 11 && icmpCode == 0) // TTL exceeded
                            {
                                string srcIp = ((IPEndPoint)remoteEP).Address.ToString();
                                DebugLog.Enqueue("TTL Exceeded from: " + srcIp);
                                reive_IP = srcIp;
                                stopListening = true;
                            }
                        }
                    }
                    catch (SocketException ex)
                    {
                        DebugLog.Enqueue("SocketException: " + ex.Message);
                        stopListening = true;
                        reive_IP = "unknown";
                    }
                }

                icmpSocket.Close();
                icmpSocket.Dispose();
            }
            catch (Exception ex)
            {
                DebugLog.Enqueue("ICMP listener error: " + ex.Message);
            }
        });
    }
    
    public static void StopIcmpListener()
    {
        stopListening = true;
    }
    
    public static void set_default_gateway()
    {
       IcmpResponders.Add("default gateway");
    }
    
    public static void add_IP(string reive_IP)
    {
       IcmpResponders.Add(reive_IP);
    }

    
    public static bool GetSocketStatus()
    {
       return icmpSocket.Poll(1, SelectMode.SelectRead);
    }

    


    public static string TcpConnectWithTtl(string ip, int port, int ttl, int timeoutMs)
    {

        Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, ttl);
        socket.ReceiveTimeout = timeoutMs;
        socket.SendTimeout = timeoutMs;

        try
        {

            IAsyncResult result = socket.BeginConnect(ip, port, null, null);
            bool success = result.AsyncWaitHandle.WaitOne(timeoutMs, true);

            if (success && socket.Connected)
            {
                socket.Close();
                socket.Dispose();
                return "Connected";
            }
            else
            {
                socket.Close();
                socket.Dispose();
                return "Timeout";
            }
        }
        catch (SocketException ex)
        {
                socket.Close();
                socket.Dispose();
            return "SocketException: " + ex.Message;
        }
        catch (Exception ex)
        {
                socket.Close();
                socket.Dispose();
            return "Exception: " + ex.Message;
        }
    }
}
"@
}

$targets = @(
  @{name ="Google DNS サーバー";IP = "57.180.197.160"; Port = 22 }
)

foreach ($target in $targets) 
{
   # ==== 実行パート ====
   $tarname = $target.name
   $targetIP = $target.IP
   $targetPort = $target.Port
   $maxTTL = 20
   $timeoutMs = 3000
   Write-Host "`n=== Target:${tarname}:${targetIP}:${targetPort} ==="

   # ===== 状態クリア =====


   Write-Host "`n=== Communication status clear ==="

   [TcpTtlTracer]::thread_started_flg = $false
   [TcpTtlTracer]::IcmpResponders = [System.Collections.Generic.List[string]]::new()
   [TcpTtlTracer]::DebugLog = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
   $field = [TcpTtlTracer].GetField("stopListening", 'NonPublic,Static')
   $field.SetValue($null, $false)
   [TcpTtlTracer]::set_default_gateway()

   Write-Host "`n=== TCP TTL Traceroute to ${targetIP}:${targetPort} ==="

   for ($ttl = 1; $ttl -le $maxTTL; $ttl++) 
   {

       if ($ttl -eq 1) 
       {
       
          $responders = [TcpTtlTracer]::IcmpResponders
          $lastHop = $responders[$ttl - 1]

           Write-Host "TTL $ttl -> $lastHop"
           continue
       }

       [TcpTtlTracer]::StartIcmpListener()
       Start-Sleep -Milliseconds 2000
       
       $result = [TcpTtlTracer]::TcpConnectWithTtl($targetIP, $targetPort, $ttl, $timeoutMs)

       while ([TcpTtlTracer]::reive_IP -eq "") 
       {
         Start-Sleep -Milliseconds 100
       }
       
       [TcpTtlTracer]::add_IP([TcpTtlTracer]::reive_IP)
       
       $responders = [TcpTtlTracer]::IcmpResponders
       $lastHop = $responders[$ttl - 1]

       if ($result -eq "Connected") 
       {
           Write-Host "TTL $ttl -> Success (Reached Target)"
           break
       } elseif ($lastHop -eq "unknown" ) 
       {
           Write-Host "TTL $ttl -> No ICMP reply (possibly filtered)"
           Start-Sleep -Milliseconds 2000

       } else {
           Write-Host "TTL $ttl -> TTL Exceeded at hop: ${lastHop}"
       }
       
       Start-Sleep -Milliseconds 2000
   }

}
