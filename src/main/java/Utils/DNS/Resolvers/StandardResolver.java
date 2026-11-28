package Utils.DNS.Resolvers;

import io.github.cdimascio.dotenv.Dotenv;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

public class StandardResolver {
    private static final Dotenv Env = Dotenv.load();
    private static final String Upstream_DNS = Env.get("StandardResolver", "1.1.1.1");
    private static final SimpleResolver Resolver;
    private static final int MinimalTTL = Integer.parseInt(Env.get("MIN_TTL", "60"));

    private static final Map<String, CacheEntry> Cache = new ConcurrentHashMap<>();

    static {
        try {
            Resolver = new SimpleResolver(Upstream_DNS);
            Resolver.setTimeout(Duration.ofSeconds(3));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static CompletableFuture<List<String>> GetIP4Async(String Domain) {
        String Normalized = Domain.toLowerCase();
        if (!Normalized.endsWith(".")) {
            Normalized += ".";
        }

        CacheEntry Cached = Cache.get(Normalized);
        if (Cached != null && !Cached.isExpired()) {
            return CompletableFuture.completedFuture(Cached.IPs());
        }

        final String FinalDomain = Normalized;
        try {
            Record QueryRecord = Record.newRecord(Name.fromString(FinalDomain, Name.root), Type.A, DClass.IN);
            Message QueryMessage = Message.newQuery(QueryRecord);

            return Resolver.sendAsync(QueryMessage)
                    .toCompletableFuture()
                    .thenApply(result -> {
                        List<String> List = new ArrayList<>();
                        long MinTTL = MinimalTTL;

                        for (Record Record : result.getSection(Section.ANSWER)) {
                            if (Record instanceof ARecord aRecord) {
                                List.add(aRecord.getAddress().getHostAddress());

                                MinTTL = Math.min(MinTTL, aRecord.getTTL());
                            }
                        }
                        if (!List.isEmpty()) { Cache.put(FinalDomain, new CacheEntry(List, System.currentTimeMillis() + (MinTTL * 1000L))); }

                        return List;
                    });
        } catch (Exception e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private record CacheEntry(List<String> IPs, long ExpiresAt) {
        boolean isExpired() {
            return System.currentTimeMillis() > ExpiresAt;
        }
    }
}