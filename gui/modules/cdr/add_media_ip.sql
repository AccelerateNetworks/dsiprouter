-- Migration: add media_ip column to acc and cdrs tables
-- Run this against the kamailio database on existing installations

ALTER TABLE `acc`
  ADD COLUMN IF NOT EXISTS `media_ip` varchar(255) NOT NULL DEFAULT '';

ALTER TABLE `cdrs`
  ADD COLUMN IF NOT EXISTS `media_ip` varchar(255) NOT NULL DEFAULT '';
