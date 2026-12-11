import { Link } from "@tanstack/react-router";
import { Page, PageHeader } from "../components/Layout";
import { Empty } from "../components/States";

export function NotFound() {
  return (
    <>
      <PageHeader title="없는 화면" />
      <Page>
        <Empty title="이 주소의 화면이 없습니다">
          <Link to="/" className="text-accent hover:underline">
            보안 개요로
          </Link>
        </Empty>
      </Page>
    </>
  );
}
