package Utils.Proxy;

import io.netty.buffer.ByteBuf;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.Logger;

import java.nio.charset.StandardCharsets;

public class SNI_Extractor {
    public static String ExtractTlsSni(ByteBuf In) {
        int Reader_Index = In.readerIndex();
        int Readable_Bytes = In.readableBytes();

        if (Readable_Bytes < 43) { return null; }
        if (In.getUnsignedByte(Reader_Index) != 0x16) { return null; }

        int Record_Length = In.getUnsignedShort(Reader_Index + 3);
        if (Readable_Bytes < 5 + Record_Length) { return null; }

        int Pos = Reader_Index + 5;
        if (In.getUnsignedByte(Pos) != 0x01) { return null; }

        Pos += 38;
        if (Pos >= Reader_Index + Readable_Bytes) { return null; }

        int Session_Id_Len = In.getUnsignedByte(Pos);
        Pos += 1 + Session_Id_Len;
        if (Pos + 2 > Reader_Index + Readable_Bytes) { return null; }

        int Cipher_Suites_Len = In.getUnsignedShort(Pos);
        Pos += 2 + Cipher_Suites_Len;
        if (Pos + 1 > Reader_Index + Readable_Bytes) { return null; }

        int Compression_Methods_Len = In.getUnsignedByte(Pos);
        Pos += 1 + Compression_Methods_Len;
        if (Pos + 2 > Reader_Index + Readable_Bytes) { return null; }

        int Extensions_Len = In.getUnsignedShort(Pos);
        Pos += 2;
        int Extensions_End = Math.min(Pos + Extensions_Len, Reader_Index + Readable_Bytes);

        while (Pos + 4 <= Extensions_End) {
            int Ext_Type = In.getUnsignedShort(Pos);
            int Ext_Len = In.getUnsignedShort(Pos + 2);
            Pos += 4;

            if (Ext_Type == 0x0000 && Pos + Ext_Len <= Extensions_End) {
                if (Ext_Len > 5 && In.getUnsignedByte(Pos + 2) == 0x00) {
                    int Name_Len = In.getUnsignedShort(Pos + 3);
                    if (Pos + 5 + Name_Len <= Extensions_End) {
                        return In.toString(Pos + 5, Name_Len, StandardCharsets.UTF_8).toLowerCase();
                    }
                }
            }
            Pos += Ext_Len;
        }

        return null;
    }

    public static String ExtractHttpHost(ByteBuf In) {
        int Readable_Bytes = In.readableBytes();
        if (Readable_Bytes == 0) {
            return null;
        }

        String Raw_Header = In.toString(In.readerIndex(), Math.min(Readable_Bytes, 4096), StandardCharsets.US_ASCII);
        String[] Lines = Raw_Header.split("\r\n");

        for (String Line : Lines) {
            if (Line.regionMatches(true, 0, "Host:", 0, 5)) {
                String Host = Line.substring(5).trim().toLowerCase();
                int Colon_Index = Host.indexOf(':');

                return Colon_Index != -1 ? Host.substring(0, Colon_Index) : Host;
            }
        }

        return null;
    }
}