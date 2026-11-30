### Testing

- Fuzz harnesses for the go-mail, go-sql-driver/mysql and mongo-driver targets wait less for hostile servers that never answer: Mongo server selection 700 ms to 300 ms, SMTP script/client/context 2 s to 800 ms, MySQL client read/write 300 ms to 120 ms. Corpus replay is 2-3x faster (Mongo 33.8 s to 15.6 s, SMTP 125 s to 50 s, MySQL LocalInfile 33.8 s to 13.7 s) with all oracles unchanged.
