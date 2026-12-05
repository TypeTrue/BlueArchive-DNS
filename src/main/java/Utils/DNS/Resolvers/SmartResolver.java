package Utils.DNS.Resolvers;

import Utils.Proxy.DomainsList;
import io.github.cdimascio.dotenv.Dotenv;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

public class SmartResolver {
    private static final Dotenv Env = Dotenv.load();
    private static final String Upstream_DNS = Env.get("StandardResolver", "1.1.1.1");
    private static final InetAddress Proxy_IPV4;
    private static final SimpleResolver Upstream_Resolver;

    private static final Map<String, CacheEntry> Cache = new ConcurrentHashMap<>();

    static {
        try {
            String Proxy_IP = Env.get("IP");
            Proxy_IPV4 = InetAddress.getByName(Proxy_IP);

            Upstream_Resolver = new SimpleResolver(Upstream_DNS);
            Upstream_Resolver.setTimeout(Duration.ofSeconds(3));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static CompletableFuture<byte[]> ResolveAsync(byte[] Raw_Query) {
        final Message Query;
        try { Query = new Message(Raw_Query); } catch (Exception e) {
            return CompletableFuture.completedFuture(new byte[0]);
        }

        Record Question = Query.getQuestion();
        if (Question == null) { return CompletableFuture.completedFuture(BuildErrorResponse(Query, Rcode.FORMERR)); }

        String Q_Name = Question.getName().toString().toLowerCase();
        int Q_Type = Question.getType();
        int Q_Class = Question.getDClass();

        if (Q_Class == DClass.IN && DomainsList.IsValidDomain(Q_Name)) { // Подмена на воооот здесь
            if (Q_Type == Type.A) { return CompletableFuture.completedFuture(BuildSpoofedAResponse(Query, Question)); }
            if (Q_Type == Type.AAAA || Q_Type == Type.HTTPS || Q_Type == Type.SVCB) { return CompletableFuture.completedFuture(BuildEmptyNoErrorResponse(Query, Question)); }
        }

        String Cache_Key = Q_Name + ":" + Type.string(Q_Type) + ":" + Q_Class;
        CacheEntry Cached = Cache.get(Cache_Key);
        if (Cached != null && !Cached.IsExpired()) { return CompletableFuture.completedFuture(CloneWithNewId(Cached.Wire_Data(), Query)); }

        return Upstream_Resolver.sendAsync(Query).toCompletableFuture().thenApply(Upstream_Response -> {
                    byte[] Response_Bytes = Upstream_Response.toWire();
                    long TTL = ExtractMinTtl(Upstream_Response);

                    if (TTL > 0 && Upstream_Response.getRcode() == Rcode.NOERROR) {
                        Cache.put(Cache_Key, new CacheEntry(Response_Bytes, System.currentTimeMillis() + (TTL * 1000L)));
                    }
                    return Response_Bytes; }).exceptionally(ex -> BuildErrorResponse(Query, Rcode.SERVFAIL));
    }

    public static CompletableFuture<InetAddress> ResolveRealIpv4Async(String Domain) {
        try {
            Name Target_Name = Name.fromString(Domain, Name.root);
            Record Question = Record.newRecord(Target_Name, Type.A, DClass.IN);
            Message Query = Message.newQuery(Question);

            return Upstream_Resolver.sendAsync(Query)
                    .toCompletableFuture()
                    .thenApply(Response -> {
                        for (Record Rec : Response.getSection(Section.ANSWER)) {
                            if (Rec instanceof ARecord A_Record) {
                                return A_Record.getAddress();
                            }
                        }
                        throw new RuntimeException("No A record found for " + Domain);
                    });
        } catch (Exception e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private static byte[] BuildSpoofedAResponse(Message Query, Record Question) {
        Message Response = CreateBaseResponse(Query, Question);
        ARecord Spoofed = new ARecord(Question.getName(), DClass.IN, 60, Proxy_IPV4);
        Response.addRecord(Spoofed, Section.ANSWER);

        return Response.toWire();
    }

    private static byte[] BuildEmptyNoErrorResponse(Message Query, Record Question) {
        return CreateBaseResponse(Query, Question).toWire();
    }

    private static byte[] BuildErrorResponse(Message Query, int Rcode_Value) {
        Message Response = new Message(Query.getHeader().getID());
        Response.getHeader().setFlag(Flags.QR);
        Response.getHeader().setRcode(Rcode_Value);
        return Response.toWire();
    }

    private static Message CreateBaseResponse(Message Query, Record Question) {
        Message Response = new Message(Query.getHeader().getID());
        Header Res_Header = Response.getHeader();
        Res_Header.setFlag(Flags.QR);
        Res_Header.setFlag(Flags.RA);
        if (Query.getHeader().getFlag(Flags.RD)) {
            Res_Header.setFlag(Flags.RD);
        }
        Response.addRecord(Question, Section.QUESTION);
        return Response;
    }

    private static byte[] CloneWithNewId(byte[] Cached_Wire, Message Current_Query) {
        byte[] Copy = Cached_Wire.clone();
        int ID = Current_Query.getHeader().getID();
        Copy[0] = (byte) ((ID >> 8) & 0xFF);
        Copy[1] = (byte) (ID & 0xFF);

        return Copy;
    }

    private static long ExtractMinTtl(Message Response) {
        List<Record> Answers = Response.getSection(Section.ANSWER);
        if (Answers.isEmpty()) return 0;

        long Min_TTL = Long.MAX_VALUE;
        for (Record Rec : Answers) {
            Min_TTL = Math.min(Min_TTL, Rec.getTTL());
        }
        return Min_TTL == Long.MAX_VALUE ? 0 : Math.min(Min_TTL, 3600);
    }

    private record CacheEntry(byte[] Wire_Data, long Expires_At) {
        boolean IsExpired() {
            return System.currentTimeMillis() > Expires_At;
        }
    }
}