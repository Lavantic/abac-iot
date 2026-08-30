INSERT INTO subjects (user_id, role, clearance_level) VALUES
('u001', 'Admin', 5),
('u002', 'Maintenance', 3),
('u003', 'Guest', 1);

INSERT INTO resources (device_id, device_type, security_label, location) VALUES
('d001', 'Smart Lock', 'High', 'Server Room'),
('d002', 'Temperature Sensor', 'Low', 'Lab A'),
('d003', 'Camera', 'Medium', 'Lab A');