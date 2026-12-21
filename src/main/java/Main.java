import Utils.Proxy.*;
import io.github.cdimascio.dotenv.Dotenv;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;
import Utils.Routing.*;

public class Main {
    public static void main(String[] args) throws InterruptedException {
        final Dotenv Env = Dotenv.load();

        Logger Logger = (Logger) LogManager.getLogger(Main.class);

        DNS_Server DNS_Server = new DNS_Server();
        SNI_Proxy SNI_Server = new SNI_Proxy();
        Epoll_Proxy Epoll_Server = new Epoll_Proxy();

        Logger.info("Starting DNS!");

        DomainsList.Init();

        /*
            Может у кого то появится вопрос, нахуя оно слушает 20000-20006 порты
            Но на деле все очень просто, через nginx и iptables проксируется трафик с портов(53, 853, 443, 80)
        */
        DNS_Server.StartUDPBootstrap(Integer.parseInt(Env.get("DNS_UDP", "20000")));
        DNS_Server.StartDOH(Integer.parseInt(Env.get("DNS_DOH_PORT", "20001")), null);
        DNS_Server.StartDNS(Integer.parseInt(Env.get("DNS_DOT_PORT", "20002")), null);

        SNI_Server.StartHttpsProxy(Integer.parseInt(Env.get("HTTPS_PORT", "20004")));
        SNI_Server.StartHttpProxy(Integer.parseInt(Env.get("HTTP_PORT", "20005"))); // не используется, служит как заглушка

        // ебал прокси))
        // 5000, 5100 порты в основном жрет nxm-eu-bagl.nexon.com, и по неведомой причине оно стучится именно на эти порты, не 443 или 80(80) как другие APi-шники
        // + Остальной трафик игры стучится на порты 50000-55000 (в основном), поэтому приходится прокидывать через ебал прокси, но прокидываю я все 65355
        Epoll_Server.StartTransparentProxy(Integer.parseInt(Env.get("EPOLL_PORT", "20006")), "nxm-eu-bagl.nexon.com");

        Logger.info("DNS Successfully started!");
    }
}