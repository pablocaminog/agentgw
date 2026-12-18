CREATE TABLE applied_config (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL,
    digest BLOB NOT NULL
);
INSERT INTO applied_config VALUES (1, 0, X'');
