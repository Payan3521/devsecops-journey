package com.devsecops.lab1.config;

import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

/**
 * Crea el esquema con un usuario administrador y luego entrega a la aplicacion
 * un usuario restringido (solo SELECT/INSERT/UPDATE sobre users).
 *
 * H2 en memoria impide separar roles con la misma naturalidad que PostgreSQL.
 * La equivalencia real (roles y privilegios por minimo privilegio) se traslada
 * al Laboratorio 2; aqui se demuestra el concepto y se prueba que DELETE/CREATE
 * fallan con el usuario de la aplicacion.
 */
@Configuration
public class DataSourceConfig {

    @Bean
    @Primary
    public DataSource dataSource(
            @Value("${app.db.url}") String url,
            @Value("${app.db.admin-user}") String adminUser,
            @Value("${app.db.admin-password}") String adminPassword,
            @Value("${app.db.user}") String appUser,
            @Value("${app.db.password}") String appPassword) {

        DriverManagerDataSource admin = new DriverManagerDataSource(url, adminUser, adminPassword);
        admin.setDriverClassName("org.h2.Driver");

        ResourceDatabasePopulator populator = new ResourceDatabasePopulator(new ClassPathResource("schema.sql"));
        populator.execute(admin);

        JdbcTemplate jdbc = new JdbcTemplate(admin);
        String quotedPassword = appPassword.replace("'", "''");
        try {
            jdbc.execute("CREATE USER " + appUser + " PASSWORD '" + quotedPassword + "'");
        } catch (RuntimeException alreadyExists) {
            jdbc.execute("ALTER USER " + appUser + " SET PASSWORD '" + quotedPassword + "'");
        }
        jdbc.execute("GRANT SELECT, INSERT, UPDATE ON users TO " + appUser);

        DriverManagerDataSource app = new DriverManagerDataSource(appUrl(url), appUser, appPassword);
        app.setDriverClassName("org.h2.Driver");
        return app;
    }

    /**
     * Las opciones de URL de H2 (DB_CLOSE_DELAY, DB_CLOSE_ON_EXIT) se ejecutan
     * como SET y requieren privilegios de administrador. El usuario de la
     * aplicacion se conecta solo al nombre de la base; el administrador ya dejo
     * la base viva con DB_CLOSE_DELAY=-1.
     */
    private static String appUrl(String url) {
        int options = url.indexOf(';');
        return options < 0 ? url : url.substring(0, options);
    }
}
