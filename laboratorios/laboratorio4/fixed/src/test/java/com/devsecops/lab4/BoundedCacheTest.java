package com.devsecops.lab4;

import com.devsecops.lab4.service.SearchService;
import com.devsecops.lab4.service.ValidationException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BoundedCacheTest {

    @Test
    void cacheNeverExceedsCapacity() {
        SearchService service = new SearchService();

        for (int i = 0; i < 10_000; i++) {
            service.search("consulta-" + i);
        }

        assertEquals(SearchService.MAX_CACHE_ENTRIES, service.cacheEntries());
        assertTrue(service.hasBoundedCapacity());
        assertTrue(service.estimatedBytes() < 500_000L,
                "100 entradas de ~1 KB deben quedar muy por debajo de 500 KB");
    }

    @Test
    void oldestEntriesAreEvicted() {
        SearchService service = new SearchService();
        service.search("clave-0");

        for (int i = 1; i <= SearchService.MAX_CACHE_ENTRIES + 50; i++) {
            service.search("clave-" + i);
        }

        assertFalse(service.search("clave-0").cacheHit(),
                "la entrada mas antigua deberia haber sido expulsada");
    }

    @Test
    void oversizedOrBlankKeysAreRejected() {
        SearchService service = new SearchService();

        assertThrows(ValidationException.class, () -> service.search("a".repeat(65)));
        assertThrows(ValidationException.class, () -> service.search(""));
        assertThrows(ValidationException.class, () -> service.search("   "));
        assertThrows(ValidationException.class, () -> service.search(null));
    }

    @Test
    void repeatedKeyDoesNotGrowCache() {
        SearchService service = new SearchService();

        for (int i = 0; i < 5_000; i++) {
            service.search("misma-clave");
        }

        assertEquals(1, service.cacheEntries());
    }
}
