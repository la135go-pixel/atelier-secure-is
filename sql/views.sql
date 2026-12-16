-- Представления для дашборда: только агрегаты, без персональных данных.
CREATE VIEW v_orders_by_status AS
SELECT status, count(*) AS cnt FROM orders GROUP BY status;

CREATE VIEW v_revenue_by_month AS
SELECT date_trunc('month', paid_at)::date AS month, sum(amount) AS revenue
FROM payments GROUP BY 1;

CREATE VIEW v_top_fabrics AS
SELECT f.name, count(*) AS orders_cnt
FROM orders o JOIN fabrics f ON f.id = o.fabric_id
GROUP BY f.name ORDER BY orders_cnt DESC LIMIT 10;

-- Выгрузка в CSV для DataLens (psql, от владельца БД):
-- \copy (SELECT * FROM v_orders_by_status)  TO 'orders_by_status.csv'  CSV HEADER
-- \copy (SELECT * FROM v_revenue_by_month)  TO 'revenue_by_month.csv'  CSV HEADER
-- \copy (SELECT * FROM v_top_fabrics)       TO 'top_fabrics.csv'       CSV HEADER
