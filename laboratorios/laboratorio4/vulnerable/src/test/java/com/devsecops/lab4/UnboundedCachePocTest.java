package com.devsecops.lab4;

import com.devsecops.lab4.service.SearchService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PoC seguro: mide el crecimiento de la cache sin generar presion real de
 * memoria (5.000 entradas, ~11 MB estimados).
 */
class UnboundedCachePocTest {

    @BeforeEach
    void resetCache() {
        SearchService.resetForTest();
    }

    @Test
    void cacheGrowsWithoutLimitForUserControlledKeys() {
        SearchService service = new SearchService();
        int entries = 5_000;

        for (int i = 0; i < entries; i++) {
            service.search("consulta-" + i + "-" + "a".repeat(32));
        }

        assertEquals(entries, SearchService.cacheEntries());
        assertFalse(service.hasBoundedCapacity());
        assertEquals(Integer.MAX_VALUE, SearchService.maxCacheEntries());
        assertTrue(SearchService.estimatedBytes() > 4_000_000L,
                "la cache deberia superar los 4 MB estimados");
    }

    @Test
    void repeatedKeyIsReusedButNeverExpires() {
        SearchService service = new SearchService();

        SearchService.SearchResult first = service.search("misma-clave");
        SearchService.SearchResult second = service.search("misma-clave");

        assertFalse(first.cacheHit());
        assertTrue(second.cacheHit());
        assertEquals(1, SearchService.cacheEntries());
    }
}
