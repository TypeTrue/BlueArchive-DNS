package Utils.Proxy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.concurrent.RecursiveTask;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

public class DomainsList {
    private static final String DomainsDirectory = "Proxies";

    private static ArrayList<String> Domains = new ArrayList<>();
    private static ArrayList<String> Exclude = new ArrayList<>();

    private static final ObjectMapper Mapper = new ObjectMapper();

    public static void Init() {
        RefreshDomains();

        new Thread(() -> {
            try {
                TimeUnit.MINUTES.sleep(2);
            } catch (InterruptedException _) {}

            RefreshDomains();
        }).start();
    }

    public static void RefreshDomains() {
        ArrayList<String> Domains_Prepared = new ArrayList<>();
        ArrayList<String> Exclude_Prepared = new ArrayList<>();

        try ( Stream<Path> Stream = Files.list( Paths.get(DomainsDirectory) ) ) {
            Stream.filter(Files::isReadable).forEach( Path -> {
                File File = new File( Path.toString() );

                try {
                    HashMap<String, Object> Data = Mapper.readValue(File, new TypeReference<>() {});

                    Object List = Data.get("List");
                    if (List instanceof HashMap<?, ?>) {
                        @SuppressWarnings("unchecked")
                        HashMap<String, Object> StringMap = (HashMap<String, Object>) List;

                        for ( Object Value : StringMap.values() ) {
                            @SuppressWarnings("unchecked")
                            ArrayList<String> DomainsList = (ArrayList<String>) Value;

                            for ( var Domain : DomainsList ) {
                                var DNS_Domain = Domain.toLowerCase().trim();
                                if (!DNS_Domain.endsWith(".")) {
                                    DNS_Domain += ".";
                                }

                                Domains_Prepared.add(DNS_Domain);
                            }
                        }
                    }

                    Object ExcludeList = Data.get("Exclude");
                    if (ExcludeList instanceof HashMap<?, ?>) {
                        @SuppressWarnings("unchecked")
                        HashMap<String, Object> StringMap = (HashMap<String, Object>) ExcludeList;

                        for ( Object Value : StringMap.values() ) {
                            @SuppressWarnings("unchecked")
                            ArrayList<String> DomainsList = (ArrayList<String>) Value;

                            for ( var Domain : DomainsList ) {
                                var DNS_Domain = Domain.toLowerCase().trim();
                                if (!DNS_Domain.endsWith(".")) {
                                    DNS_Domain += ".";
                                }

                                Exclude_Prepared.add(DNS_Domain);
                            }
                        }
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

        Domains = Domains_Prepared;
        Exclude = Exclude_Prepared;
    }

    public static boolean IsValidDomain(String Domain) {
        if (Domain == null || Domain.isEmpty()) {
            return false;
        }

        String Normalized_Domain = Domain.toLowerCase().trim();
        if (!Normalized_Domain.endsWith(".")) {
            Normalized_Domain += ".";
        }

        for (String ExcludeDomain : Exclude) {
            if (ExcludeDomain.equals(Normalized_Domain)) { return false; }
        }

        for (String AllowedDomain : Domains) {
            if (AllowedDomain.startsWith("*.")) {
                String Suffix = AllowedDomain.substring(2);

                if (Normalized_Domain.equals(Suffix) || Normalized_Domain.endsWith("." + Suffix)) {
                    return true;
                }
            }
            else if (Normalized_Domain.equals(AllowedDomain)) {
                return true;
            }
        }

        return false;
    }

    public static ArrayList<String> GetDomains() {
        return Domains;
    }
}